// apkscan native 取证运行时兼容层（best-effort，纯 native，不依赖 Java.perform）：
// 中和加固/native 样本在 libc/syscall 层面对 frida/root/ptrace 的自我检测，使样本能在取证机上
// 正常运行并被观测；仅作用于样本自身进程，不接触任何第三方基础设施。
// 副产物——样本每次 native 自我检测尝试均作为反分析研判信号上报（消息 type=apkscan-antidetect，上限 1000 条）。
(function () {
    'use strict';

    // ---- Frida 16/17 双向兼容的导出符号解析（内联单文件，绝不抛）----
    function resolveExport(moduleName, symbolName) {
        try {
            if (typeof Module.getGlobalExportByName === 'function') {
                if (moduleName === null) {
                    return Module.findGlobalExportByName(symbolName);
                }
                var m = Process.findModuleByName(moduleName);
                return m ? m.findExportByName(symbolName) : null;
            }
        } catch (e) {
            return null;
        }
        try {
            return Module.findExportByName(moduleName, symbolName);
        } catch (e) {
            return null;
        }
    }

    var _nad_count = 0;
    var _NAD_CAP = 1000;
    function nadEmit(kind, probe) {
        try {
            if (_nad_count >= _NAD_CAP) return;
            _nad_count += 1;
            send({
                type: 'apkscan-antidetect',
                kind: kind,
                probe: ('' + probe).slice(0, 200),
                bypassed: true,
                ts: Date.now()
            });
        } catch (e) {}
    }

    var _ENOENT = 2;
    var _ECONNREFUSED = 111;
    var _O_RDONLY = 0;
    var _SEEK_SET = 0;
    var _MAX_PROC_READ = 2 * 1024 * 1024; // 2 MiB 安全上限，防超大读卡死

    // ---- 基础 libc 原语（构造 memfd 过滤重定向，缺失时安全回退直通）----
    var _openRaw = null;
    var _readRaw = null;
    var _writeRaw = null;
    var _closeRaw = null;
    var _lseekRaw = null;
    var _memfdCreate = null;
    var _fdopenRaw = null;
    var _syscallRaw = null;
    var _strlenRaw = null;

    function _bindNative(name, retType, argTypes) {
        try {
            var p = resolveExport('libc.so', name) || resolveExport(null, name);
            if (!p) return null;
            return new NativeFunction(p, retType, argTypes);
        } catch (e) {
            return null;
        }
    }

    _openRaw = _bindNative('open', 'int', ['pointer', 'int', 'int']);
    _readRaw = _bindNative('read', 'long', ['int', 'pointer', 'ulong']);
    _writeRaw = _bindNative('write', 'long', ['int', 'pointer', 'ulong']);
    _closeRaw = _bindNative('close', 'int', ['int']);
    _lseekRaw = _bindNative('lseek', 'long', ['int', 'long', 'int']);
    _memfdCreate = _bindNative('memfd_create', 'int', ['pointer', 'uint']);
    _fdopenRaw = _bindNative('fdopen', 'pointer', ['int', 'pointer']);
    _syscallRaw = _bindNative('syscall', 'long', ['long', 'pointer', 'uint']);
    _strlenRaw = _bindNative('strlen', 'ulong', ['pointer']);

    function _createMemfd(tag) {
        var nameBuf = Memory.allocUtf8String(tag || 'anon');
        try {
            if (_memfdCreate) {
                var fd = _memfdCreate(nameBuf, 0);
                if (fd >= 0) return fd;
            }
        } catch (e) {}
        // Android 低版本 libc 未导 memfd_create 时按架构号走 syscall 回退
        try {
            if (_syscallRaw) {
                var nr = -1;
                if (Process.arch === 'arm64') nr = 279;
                else if (Process.arch === 'arm') nr = 385;
                else if (Process.arch === 'x64') nr = 319;
                else if (Process.arch === 'ia32') nr = 356;
                if (nr >= 0) {
                    var sfd = _syscallRaw(nr, nameBuf, 0);
                    if (sfd >= 0) return sfd;
                }
            }
        } catch (e) {}
        return -1;
    }

    var _HIDDEN_FRIDA_PATHS = [
        '/data/local/tmp/re.frida.server',
        '/data/local/tmp/frida-server',
        're.frida.server',
        'frida-server',
        'frida-agent',
        'frida-gadget'
    ];

    var _HIDDEN_ROOT_PATHS = [
        '/sbin/su',
        '/system/bin/su',
        '/system/xbin/su',
        '/vendor/bin/su',
        '/su/bin/su',
        '/data/local/su',
        '/data/local/bin/su',
        '/data/local/xbin/su',
        '/sbin/.magisk',
        '/data/adb/magisk',
        '/data/adb/ksu',
        '/data/adb/ap',
        'magisk',
        'supersu',
        'busybox'
    ];

    function classifyHiddenPath(path) {
        if (!path) return '';
        var p = ('' + path).toLowerCase();
        for (var i = 0; i < _HIDDEN_FRIDA_PATHS.length; i++) {
            if (p.indexOf(_HIDDEN_FRIDA_PATHS[i]) >= 0) return 'frida';
        }
        for (var j = 0; j < _HIDDEN_ROOT_PATHS.length; j++) {
            var needle = _HIDDEN_ROOT_PATHS[j];
            if (needle.charAt(0) === '/') {
                if (p === needle || p.indexOf(needle + '/') === 0) return 'root';
            } else if (p.indexOf(needle) >= 0) {
                return 'root';
            }
        }
        return '';
    }

    function classifyProcFilter(path) {
        if (!path) return '';
        var p = '' + path;
        if (/^\/proc\/(?:self|\d+)\/(?:maps|smaps)$/.test(p)) return 'maps';
        if (/^\/proc\/(?:self|\d+)\/status$/.test(p)) return 'status';
        if (/^\/proc\/net\/tcp6?$/.test(p)) return 'net_tcp';
        if (/^\/proc\/(?:self|\d+)\/(?:mountinfo|mounts)$/.test(p)) return 'mountinfo';
        return '';
    }

    var _TRACER_ZERO_BYTES = new Uint8Array([84, 114, 97, 99, 101, 114, 80, 105, 100, 58, 9, 48]);
    var _TRACER_ZERO_LF_BYTES = new Uint8Array([84, 114, 97, 99, 101, 114, 80, 105, 100, 58, 9, 48, 10]);

    function _asciiLine(bytes, start, end, toLower) {
        var chars = [];
        for (var i = start; i < end; i++) {
            var b = bytes[i];
            if (toLower && b >= 0x41 && b <= 0x5a) b += 32;
            chars.push(String.fromCharCode(b < 0x80 ? b : 0x3f));
        }
        return chars.join('');
    }

    function filterProcBytes(kind, rawBytes) {
        var kept = [];
        var totalLen = 0;
        var hitKind = '';
        var n = rawBytes ? rawBytes.length : 0;
        var pos = 0;
        while (pos < n) {
            var nl = pos;
            while (nl < n && rawBytes[nl] !== 0x0a) nl++;
            var hasLf = nl < n && rawBytes[nl] === 0x0a;
            var lineEndWithLf = hasLf ? nl + 1 : nl;
            var low = _asciiLine(rawBytes, pos, nl, true);
            if (kind === 'maps') {
                if (low.indexOf('frida') >= 0 || low.indexOf('gum-js') >= 0 ||
                    low.indexOf('gmain') >= 0 || low.indexOf('linjector') >= 0 ||
                    low.indexOf('re.frida.server') >= 0 || low.indexOf('fxapk_ad') >= 0) {
                    hitKind = 'frida';
                    pos = lineEndWithLf;
                    continue;
                }
                if (low.indexOf('magisk') >= 0 || low.indexOf('lsposed') >= 0 ||
                    low.indexOf('xposed') >= 0 || low.indexOf('zygisk') >= 0) {
                    hitKind = hitKind || 'root';
                    pos = lineEndWithLf;
                    continue;
                }
                var mSlice = rawBytes.subarray(pos, lineEndWithLf);
                kept.push(mSlice);
                totalLen += mSlice.length;
            } else if (kind === 'status') {
                var rawAscii = _asciiLine(rawBytes, pos, nl, false);
                if (/^TracerPid:\s*[1-9]\d*/.test(rawAscii)) {
                    hitKind = 'frida';
                    var rep = hasLf ? _TRACER_ZERO_LF_BYTES : _TRACER_ZERO_BYTES;
                    kept.push(rep);
                    totalLen += rep.length;
                } else {
                    var sSlice = rawBytes.subarray(pos, lineEndWithLf);
                    kept.push(sSlice);
                    totalLen += sSlice.length;
                }
            } else if (kind === 'net_tcp') {
                // 27042 = 0x69A2, 27043 = 0x69A3
                if (low.indexOf(':69a2') >= 0 || low.indexOf(':69a3') >= 0) {
                    hitKind = 'frida';
                    pos = lineEndWithLf;
                    continue;
                }
                var tSlice = rawBytes.subarray(pos, lineEndWithLf);
                kept.push(tSlice);
                totalLen += tSlice.length;
            } else if (kind === 'mountinfo') {
                if (low.indexOf('magisk') >= 0 || low.indexOf('zygisk') >= 0 ||
                    low.indexOf('apatch') >= 0 || low.indexOf('ksu') >= 0 ||
                    low.indexOf('frida') >= 0) {
                    hitKind = low.indexOf('frida') >= 0 ? 'frida' : (hitKind || 'root');
                    pos = lineEndWithLf;
                    continue;
                }
                var miSlice = rawBytes.subarray(pos, lineEndWithLf);
                kept.push(miSlice);
                totalLen += miSlice.length;
            } else {
                var dSlice = rawBytes.subarray(pos, lineEndWithLf);
                kept.push(dSlice);
                totalLen += dSlice.length;
            }
            pos = lineEndWithLf;
        }
        var outBytes = new Uint8Array(totalLen);
        var off = 0;
        for (var j = 0; j < kept.length; j++) {
            outBytes.set(kept[j], off);
            off += kept[j].length;
        }
        return { bytes: outBytes, hitKind: hitKind };
    }

    var _inHelperTids = {};

    function _isInHelper() {
        try {
            return !!_inHelperTids[Process.getCurrentThreadId()];
        } catch (e) {
            return false;
        }
    }

    function _enterHelper() {
        var tid = Process.getCurrentThreadId();
        _inHelperTids[tid] = (_inHelperTids[tid] || 0) + 1;
        return tid;
    }

    function _leaveHelper(tid) {
        if (tid === undefined || tid === null) return;
        var next = (_inHelperTids[tid] || 1) - 1;
        if (next <= 0) {
            delete _inHelperTids[tid];
        } else {
            _inHelperTids[tid] = next;
        }
    }

    function buildFilteredMemfd(origPath, filterKind) {
        if (!_openRaw || !_readRaw || !_writeRaw || !_closeRaw || !_lseekRaw) return -1;
        if (_isInHelper()) return -1;
        var tid = _enterHelper();
        var srcFd = -1;
        var dstFd = -1;
        try {
            srcFd = _openRaw(Memory.allocUtf8String(origPath), _O_RDONLY, 0);
            if (srcFd < 0) return -1;
            var chunk = Memory.alloc(16384);
            var rawChunks = [];
            var total = 0;
            while (total < _MAX_PROC_READ) {
                var want = Math.min(16384, _MAX_PROC_READ - total);
                var n = _readRaw(srcFd, chunk, want);
                if (n <= 0) break;
                var ab = chunk.readByteArray(n);
                if (!ab) break;
                var piece = new Uint8Array(ab);
                if (piece.length === 0) break;
                rawChunks.push(piece);
                total += piece.length;
            }
            _closeRaw(srcFd);
            srcFd = -1;

            var rawAll = new Uint8Array(total);
            var rawOff = 0;
            for (var rcIdx = 0; rcIdx < rawChunks.length; rcIdx++) {
                rawAll.set(rawChunks[rcIdx], rawOff);
                rawOff += rawChunks[rcIdx].length;
            }
            var filtered = filterProcBytes(filterKind, rawAll);
            if (filtered.hitKind) {
                nadEmit(filtered.hitKind, 'proc_filter:' + origPath);
            }
            dstFd = _createMemfd('proc_view');
            if (dstFd < 0) return -1;
            var outBytes = filtered.bytes;
            var outLen = outBytes.length;
            if (outLen > 0) {
                var outBuf = Memory.alloc(outLen);
                outBuf.writeByteArray(outBytes.buffer);
                var written = 0;
                while (written < outLen) {
                    var w = _writeRaw(dstFd, outBuf.add(written), outLen - written);
                    if (w <= 0) {
                        _closeRaw(dstFd);
                        return -1;
                    }
                    written += w;
                }
            }
            _lseekRaw(dstFd, 0, _SEEK_SET);
            return dstFd;
        } catch (e) {
            if (srcFd >= 0) {
                try { _closeRaw(srcFd); } catch (e2) {}
            }
            if (dstFd >= 0) {
                try { _closeRaw(dstFd); } catch (e3) {}
            }
            return -1;
        } finally {
            _leaveHelper(tid);
        }
    }

    // ---- 1) openat / open / __open_2 / fopen：隐藏特征路径 + 过滤 /proc/* ----
    function hookOpenLike(symName, pathArgIdx) {
        try {
            var fnPtr = resolveExport('libc.so', symName) || resolveExport(null, symName);
            if (!fnPtr) return;
            Interceptor.attach(fnPtr, {
                onEnter: function (args) {
                    this.hideKind = '';
                    this.origPath = '';
                    this.filterKind = '';
                    this.isReadOnly = true;
                    if (_isInHelper()) return;
                    try {
                        var p = args[pathArgIdx];
                        if (!p || p.isNull()) return;
                        var path = p.readUtf8String();
                        if (!path) return;
                        this.origPath = path;
                        var hk = classifyHiddenPath(path);
                        if (hk) {
                            this.hideKind = hk;
                            return;
                        }
                        var fk = classifyProcFilter(path);
                        if (fk) {
                            this.filterKind = fk;
                        }
                    } catch (e) {}
                },
                onLeave: function (retval) {
                    if (_isInHelper()) return;
                    try {
                        if (this.hideKind) {
                            nadEmit(this.hideKind, symName + ':' + this.origPath);
                            if (retval.toInt32() >= 0 && _closeRaw) {
                                var tid1 = _enterHelper();
                                try { _closeRaw(retval.toInt32()); } finally { _leaveHelper(tid1); }
                            }
                            this.errno = _ENOENT;
                            retval.replace(ptr(-1));
                            return;
                        }
                        if (this.filterKind && retval.toInt32() >= 0) {
                            var mfd = buildFilteredMemfd(this.origPath, this.filterKind);
                            if (mfd >= 0) {
                                if (_closeRaw) {
                                    var tid2 = _enterHelper();
                                    try { _closeRaw(retval.toInt32()); } finally { _leaveHelper(tid2); }
                                }
                                retval.replace(ptr(mfd));
                            }
                        }
                    } catch (e) {}
                }
            });
        } catch (e) {}
    }

    hookOpenLike('openat', 1);
    hookOpenLike('open', 0);
    hookOpenLike('__open_2', 0);

    // fopen(path, mode)
    try {
        var fopenPtr = resolveExport('libc.so', 'fopen') || resolveExport(null, 'fopen');
        var fcloseRaw = _bindNative('fclose', 'int', ['pointer']);
        if (fopenPtr) {
            Interceptor.attach(fopenPtr, {
                onEnter: function (args) {
                    this.hideKind = '';
                    this.origPath = '';
                    this.filterKind = '';
                    this.mode = 'r';
                    if (_isInHelper()) return;
                    try {
                        if (!args[0] || args[0].isNull()) return;
                        var path = args[0].readUtf8String();
                        if (!path) return;
                        this.origPath = path;
                        if (args[1] && !args[1].isNull()) {
                            var mode = args[1].readUtf8String();
                            if (mode) this.mode = mode;
                        }
                        var hk = classifyHiddenPath(path);
                        if (hk) {
                            this.hideKind = hk;
                            return;
                        }
                        if (this.mode.indexOf('r') >= 0) {
                            var fk = classifyProcFilter(path);
                            if (fk) this.filterKind = fk;
                        }
                    } catch (e) {}
                },
                onLeave: function (retval) {
                    if (_isInHelper()) return;
                    try {
                        if (this.hideKind) {
                            nadEmit(this.hideKind, 'fopen:' + this.origPath);
                            if (!retval.isNull() && fcloseRaw) {
                                var tid3 = _enterHelper();
                                try { fcloseRaw(retval); } finally { _leaveHelper(tid3); }
                            }
                            this.errno = _ENOENT;
                            retval.replace(ptr(0));
                            return;
                        }
                        if (this.filterKind && !retval.isNull() && _fdopenRaw) {
                            var mfd = buildFilteredMemfd(this.origPath, this.filterKind);
                            if (mfd >= 0) {
                                var tid4 = _enterHelper();
                                var newFp = ptr(0);
                                try {
                                    newFp = _fdopenRaw(mfd, Memory.allocUtf8String(this.mode));
                                } finally {
                                    _leaveHelper(tid4);
                                }
                                if (!newFp.isNull()) {
                                    if (fcloseRaw) {
                                        var tid5 = _enterHelper();
                                        try { fcloseRaw(retval); } finally { _leaveHelper(tid5); }
                                    }
                                    retval.replace(newFp);
                                } else if (_closeRaw) {
                                    var tid6 = _enterHelper();
                                    try { _closeRaw(mfd); } finally { _leaveHelper(tid6); }
                                }
                            }
                        }
                    } catch (e) {}
                }
            });
        }
    } catch (e) {}

    // access / faccessat：隐藏 su / magisk / re.frida.server
    function hookStatLike(symName, pathArgIdx) {
        try {
            var fnPtr = resolveExport('libc.so', symName) || resolveExport(null, symName);
            if (!fnPtr) return;
            Interceptor.attach(fnPtr, {
                onEnter: function (args) {
                    this.hideKind = '';
                    this.origPath = '';
                    try {
                        var p = args[pathArgIdx];
                        if (!p || p.isNull()) return;
                        var path = p.readUtf8String();
                        if (!path) return;
                        var hk = classifyHiddenPath(path);
                        if (hk) {
                            this.hideKind = hk;
                            this.origPath = path;
                        }
                    } catch (e) {}
                },
                onLeave: function (retval) {
                    try {
                        if (this.hideKind) {
                            nadEmit(this.hideKind, symName + ':' + this.origPath);
                            this.errno = _ENOENT;
                            retval.replace(ptr(-1));
                        }
                    } catch (e) {}
                }
            });
        } catch (e) {}
    }

    hookStatLike('access', 0);
    hookStatLike('faccessat', 1);
    hookStatLike('stat', 0);
    hookStatLike('lstat', 0);
    hookStatLike('fstatat', 1);

    // ---- 2) readlinkat / readlink：净化 /proc/self/fd/* 与 /proc/<pid>/fd/* ----
    function hookReadlinkLike(symName, pathIdx, bufIdx, sizeIdx) {
        try {
            var fnPtr = resolveExport('libc.so', symName) || resolveExport(null, symName);
            if (!fnPtr) return;
            Interceptor.attach(fnPtr, {
                onEnter: function (args) {
                    this.watch = false;
                    this.buf = args[bufIdx];
                    this.bufsiz = 0;
                    this.path = '';
                    try {
                        if (!args[pathIdx] || args[pathIdx].isNull()) return;
                        var p = args[pathIdx].readUtf8String();
                        if (!p) return;
                        if (/^\/proc\/(?:self|\d+)\/fd\/\d+$/.test(p)) {
                            this.watch = true;
                            this.path = p;
                            this.bufsiz = args[sizeIdx].toInt32();
                        }
                    } catch (e) {}
                },
                onLeave: function (retval) {
                    try {
                        if (!this.watch || !this.buf || this.buf.isNull()) return;
                        var n = retval.toInt32();
                        if (n <= 0 || this.bufsiz <= 0) return;
                        var link = this.buf.readUtf8String(Math.min(n, 512));
                        if (!link) return;
                        var low = link.toLowerCase();
                        var kind = '';
                        if (low.indexOf('frida') >= 0 || low.indexOf('gum-js') >= 0 ||
                            low.indexOf('linjector') >= 0 || low.indexOf('memfd:proc_view') >= 0) {
                            kind = 'frida';
                        } else if (low.indexOf('magisk') >= 0 || low.indexOf('zygisk') >= 0) {
                            kind = 'root';
                        }
                        if (kind) {
                            nadEmit(kind, symName + ':' + this.path + '->' + link);
                            var safe = '/dev/null';
                            var copyLen = Math.min(safe.length, this.bufsiz);
                            var outBytes = [];
                            for (var ci = 0; ci < copyLen; ci++) {
                                outBytes.push(safe.charCodeAt(ci));
                            }
                            this.buf.writeByteArray(outBytes);
                            retval.replace(ptr(copyLen));
                        }
                    } catch (e) {}
                }
            });
        } catch (e) {}
    }

    hookReadlinkLike('readlinkat', 1, 2, 3);
    hookReadlinkLike('readlink', 0, 1, 2);

    // ---- 3) strstr / strcasestr：有界（<= 64 字节 needle）屏蔽 Frida/端口探针 ----
    var _STRSTR_NEEDLES = [
        'frida',
        'gum-js-loop',
        'gum-js',
        'gmain',
        'linjector',
        'libfrida',
        're.frida.server',
        '27042',
        '27043',
        ':69a2',
        ':69a3'
    ];

    function matchBoundedNeedle(needlePtr) {
        if (!needlePtr || needlePtr.isNull()) return '';
        try {
            // 有界读取最多 65 字节，仅接受 <= 64 字节 needle，避免扫大 buffer
            var len = 0;
            while (len <= 64 && needlePtr.add(len).readU8() !== 0) {
                len += 1;
            }
            if (len === 0 || len > 64) return '';
            var s = needlePtr.readUtf8String(len);
            if (!s) return '';
            var low = s.toLowerCase();
            for (var i = 0; i < _STRSTR_NEEDLES.length; i++) {
                if (low.indexOf(_STRSTR_NEEDLES[i]) >= 0) {
                    return s;
                }
            }
        } catch (e) {}
        return '';
    }

    function hookStrstrLike(symName) {
        try {
            var fnPtr = resolveExport('libc.so', symName) || resolveExport(null, symName);
            if (!fnPtr) return;
            Interceptor.attach(fnPtr, {
                onEnter: function (args) {
                    this.needle = matchBoundedNeedle(args[1]);
                },
                onLeave: function (retval) {
                    try {
                        if (this.needle && !retval.isNull()) {
                            nadEmit('frida', symName + ':' + this.needle);
                            retval.replace(ptr(0));
                        }
                    } catch (e) {}
                }
            });
        } catch (e) {}
    }

    hookStrstrLike('strstr');
    hookStrstrLike('strcasestr');

    // ---- 4) connect：拦截本机回环到 27042/27043 的 Frida 端口探测（返回 ECONNREFUSED）----
    try {
        var connectPtr = resolveExport('libc.so', 'connect') || resolveExport(null, 'connect');
        if (connectPtr) {
            Interceptor.attach(connectPtr, {
                onEnter: function (args) {
                    this.blockPort = 0;
                    try {
                        var sa = args[1];
                        var addrlen = args[2].toInt32();
                        if (!sa || sa.isNull() || addrlen < 8) return;
                        var fam = sa.readU16();
                        var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
                        if (port !== 27042 && port !== 27043) return;
                        if (fam === 2) {
                            // AF_INET: 127.0.0.0/8 或 0.0.0.0
                            var b0 = sa.add(4).readU8();
                            var b1 = sa.add(5).readU8();
                            var b2 = sa.add(6).readU8();
                            var b3 = sa.add(7).readU8();
                            if (b0 === 127 || (b0 === 0 && b1 === 0 && b2 === 0 && b3 === 0)) {
                                this.blockPort = port;
                            }
                        } else if (fam === 10 && addrlen >= 24) {
                            // AF_INET6: ::1 或 ::ffff:127.x.x.x
                            var isLoop6 = true;
                            for (var k = 0; k < 15; k++) {
                                if (sa.add(8 + k).readU8() !== 0) { isLoop6 = false; break; }
                            }
                            if (isLoop6 && sa.add(23).readU8() === 1) {
                                this.blockPort = port;
                            } else {
                                var isV4Mapped = true;
                                for (var m = 0; m < 10; m++) {
                                    if (sa.add(8 + m).readU8() !== 0) { isV4Mapped = false; break; }
                                }
                                if (
                                    isV4Mapped &&
                                    sa.add(18).readU8() === 0xff &&
                                    sa.add(19).readU8() === 0xff &&
                                    sa.add(20).readU8() === 127
                                ) {
                                    this.blockPort = port;
                                }
                            }
                        }
                    } catch (e) {}
                },
                onLeave: function (retval) {
                    try {
                        if (this.blockPort) {
                            nadEmit('frida', 'connect:loopback:' + this.blockPort);
                            this.errno = _ECONNREFUSED;
                            retval.replace(ptr(-1));
                        }
                    } catch (e) {}
                }
            });
        }
    } catch (e) {}

    console.log('[apkscan] native antidetect runtime-compat installed');
})();
