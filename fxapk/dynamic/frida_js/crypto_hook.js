
// 取证用途：对取证样本自身在分析机上做运行时观测，产出端点/密钥/独特串等线索，不面向任何第三方基础设施。
// apkscan 运行时密钥 hook（best-effort）：抓活体 AES key/iv/明文/密文回传 Python。
var _coverage = (typeof globalThis !== 'undefined' && globalThis.__fxapkProbeCoverage) || {
    perform: function (_family, callback) {
        try { if (typeof Java !== 'undefined' && (!('available' in Java) || Java.available)) Java.perform(callback); } catch (_) {}
    },
    attempted: function () {}, installed: function () {}, registrationError: function () {},
    trigger: function () {}, drop: function () {}, truncated: function () {}
};
_coverage.perform('crypto', function () {
    var _seen = {};
    var _count = 0;
    var _CAP = 4000;          // 与 Python _SINK_CAP 对齐
    var _MAXB = 65536;        // 明文/密文回传字节上限

    function b2hex(bytes) {
        if (bytes === null || bytes === undefined) return null;
        try {
            var out = '';
            var length = bytes.length;
            if (length > _MAXB) {
                _coverage.truncated('crypto', 'events');
                length = _MAXB;
            }
            for (var i = 0; i < length; i++) {
                var b = bytes[i] & 0xff;
                out += ('0' + b.toString(16)).slice(-2);
            }
            return out;
        } catch (e) { return null; }
    }
    function b2b64(bytes) {
        if (bytes === null || bytes === undefined) return null;
        try {
            var B64 = Java.use('android.util.Base64');
            return B64.encodeToString(bytes, 2 /* NO_WRAP */);
        } catch (e) { return null; }
    }
    function clip(bytes) {
        // 超大体（上传/下载）截断到 _MAXB，避免刷爆通道。
        if (bytes === null || bytes === undefined) return null;
        try {
            if (bytes.length > _MAXB) {
                _coverage.truncated('crypto', 'events');
                var sub = Java.array('byte', Array.prototype.slice.call(bytes, 0, _MAXB));
                return sub;
            }
        } catch (e) {}
        return bytes;
    }
    function emit(p) {
        try {
            if (_count >= _CAP) { _coverage.drop('crypto', 'events'); return; }
            if (p.event === 'init') {
                var k = (p.src || '') + '|' + (p.transformation || '') + '|' +
                        (p.key_hex || '') + '|' + (p.iv_hex || '');
                if (_seen[k]) return;
                _seen[k] = true;
            }
            _count += 1;
            p.type = 'apkscan-crypto';
            send(p);
        } catch (e) { /* 回传失败不得炸会话 */ }
    }

    // --- javax.crypto.Cipher：init 抓 key/iv，doFinal 抓明文/密文 ---------
    try {
        var Cipher = Java.use('javax.crypto.Cipher');
        var System = Java.use('java.lang.System');
        var _state = {};  // identityHashCode -> {opmode,transformation,key_hex,iv_hex}

        Cipher.init.overloads.forEach(function (ov) {
            _coverage.attempted('crypto', 'cipher_init');
            ov.implementation = function () {
                _coverage.trigger('crypto', 'cipher_init');
                var args = arguments;
                try {
                    var opmode = (args.length > 0) ? args[0] : 0;
                    var transformation = '';
                    try { transformation = this.getAlgorithm(); } catch (e) {}
                    var key_hex = null, iv_hex = null;
                    for (var i = 1; i < args.length; i++) {
                        var a = args[i];
                        if (a === null || a === undefined) continue;
                        try { if (a.getEncoded) { var enc = a.getEncoded(); if (enc !== null) key_hex = b2hex(enc); } } catch (e) {}
                        try { if (a.getIV) { var iv = a.getIV(); if (iv !== null) iv_hex = b2hex(iv); } } catch (e) {}
                    }
                    var id = System.identityHashCode(this);
                    _state[id] = {opmode: opmode, transformation: transformation, key_hex: key_hex, iv_hex: iv_hex};
                    emit({src: 'cipher', event: 'init', transformation: transformation,
                          opmode: opmode, key_hex: key_hex, iv_hex: iv_hex, ts: Date.now()});
                } catch (e) {}
                return ov.apply(this, args);
            };
            _coverage.installed('crypto', 'cipher_init');
        });

        Cipher.doFinal.overloads.forEach(function (ov) {
            _coverage.attempted('crypto', 'cipher_final');
            ov.implementation = function () {
                _coverage.trigger('crypto', 'cipher_final');
                var args = arguments;
                var out = ov.apply(this, args);
                try {
                    var id = System.identityHashCode(this);
                    var st = _state[id] || {};
                    var inb = (args.length > 0 && args[0] !== null && args[0] !== undefined &&
                               args[0].length !== undefined) ? args[0] : null;
                    var outb = (out !== null && out !== undefined && out.length !== undefined) ? out : null;
                    var plaintext_b64 = null, ciphertext_hex = null;
                    if (st.opmode === 2 /* DECRYPT */) {
                        plaintext_b64 = b2b64(clip(outb));
                        ciphertext_hex = b2hex(clip(inb));
                    } else { /* ENCRYPT 或未知：入=明文 出=密文 */
                        plaintext_b64 = b2b64(clip(inb));
                        ciphertext_hex = b2hex(clip(outb));
                    }
                    emit({src: 'cipher', event: 'doFinal', transformation: st.transformation || '',
                          opmode: st.opmode || 0, key_hex: st.key_hex || null, iv_hex: st.iv_hex || null,
                          plaintext_b64: plaintext_b64, ciphertext_hex: ciphertext_hex, ts: Date.now()});
                    // doFinal 即终结：清掉本实例状态，避免对象被 GC 后 identityHashCode 复用导致
                    // 新对象错读旧 key（cipher 复用须先 re-init，会重填 _state）。
                    try { delete _state[id]; } catch (e2) {}
                } catch (e) {}
                return out;
            };
            _coverage.installed('crypto', 'cipher_final');
        });
        console.log('[apkscan] javax.crypto.Cipher hooked');
    } catch (e) {
        _coverage.registrationError('crypto', 'cipher_init');
        _coverage.registrationError('crypto', 'cipher_final');
        console.log('[apkscan] Cipher hook skip: ' + e);
    }

    // --- SecretKeySpec.$init：构造期抓原始 key bytes（覆盖 getEncoded 被混淆/返回 null）---
    try {
        var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
        var secretKey = SecretKeySpec.$init.overload('[B', 'java.lang.String');
        _coverage.attempted('crypto', 'secret_key');
        secretKey.implementation = function (keyBytes, algo) {
            _coverage.trigger('crypto', 'secret_key');
            try {
                emit({src: 'secretkeyspec', event: 'init', transformation: '' + algo,
                      key_hex: b2hex(keyBytes), ts: Date.now()});
            } catch (e) {}
            return this.$init(keyBytes, algo);
        };
        _coverage.installed('crypto', 'secret_key');
        // 带 offset/length 的构造（部分库用此形式，否则漏 key）。
        var secretKeySlice = SecretKeySpec.$init.overload(
            '[B', 'int', 'int', 'java.lang.String'
        );
        _coverage.attempted('crypto', 'secret_key');
        secretKeySlice.implementation = function (keyBytes, off, len, algo) {
                _coverage.trigger('crypto', 'secret_key');
                try {
                    var sub = null;
                    try { sub = Java.array('byte', Array.prototype.slice.call(keyBytes, off, off + len)); } catch (e3) { sub = keyBytes; }
                    emit({src: 'secretkeyspec', event: 'init', transformation: '' + algo,
                          key_hex: b2hex(sub), ts: Date.now()});
                } catch (e) {}
                return this.$init(keyBytes, off, len, algo);
            };
        _coverage.installed('crypto', 'secret_key');
        console.log('[apkscan] SecretKeySpec hooked');
    } catch (e) {
        _coverage.registrationError('crypto', 'secret_key');
        console.log('[apkscan] SecretKeySpec hook skip: ' + e);
    }

    // --- IvParameterSpec.$init：抓 iv bytes -------------------------------
    try {
        var IvParameterSpec = Java.use('javax.crypto.spec.IvParameterSpec');
        var ivSpec = IvParameterSpec.$init.overload('[B');
        _coverage.attempted('crypto', 'iv_spec');
        ivSpec.implementation = function (ivBytes) {
            _coverage.trigger('crypto', 'iv_spec');
            try {
                emit({src: 'ivspec', event: 'init', iv_hex: b2hex(ivBytes), ts: Date.now()});
            } catch (e) {}
            return this.$init(ivBytes);
        };
        _coverage.installed('crypto', 'iv_spec');
        console.log('[apkscan] IvParameterSpec hooked');
    } catch (e) {
        _coverage.registrationError('crypto', 'iv_spec');
        console.log('[apkscan] IvParameterSpec hook skip: ' + e);
    }

    // --- javax.crypto.Mac：HMAC 签名 key（反诈常用签名）------------------
    try {
        var Mac = Java.use('javax.crypto.Mac');
        function _emitMacKey(self, key) {
            try {
                var transformation = '';
                try { transformation = self.getAlgorithm(); } catch (e) {}
                var key_hex = null;
                try { if (key.getEncoded) { var enc = key.getEncoded(); if (enc !== null) key_hex = b2hex(enc); } } catch (e) {}
                emit({src: 'mac', event: 'init', transformation: transformation, key_hex: key_hex, ts: Date.now()});
            } catch (e) {}
        }
        var macInit = Mac.init.overload('java.security.Key');
        _coverage.attempted('crypto', 'mac_init');
        macInit.implementation = function (key) {
            _coverage.trigger('crypto', 'mac_init');
            _emitMacKey(this, key);
            return this.init(key);
        };
        _coverage.installed('crypto', 'mac_init');
        var macInitSpec = Mac.init.overload(
            'java.security.Key', 'java.security.spec.AlgorithmParameterSpec'
        );
        _coverage.attempted('crypto', 'mac_init');
        macInitSpec.implementation = function (key, spec) {
                _coverage.trigger('crypto', 'mac_init');
                _emitMacKey(this, key);
                return this.init(key, spec);
            };
        _coverage.installed('crypto', 'mac_init');
        console.log('[apkscan] Mac hooked');
    } catch (e) {
        _coverage.registrationError('crypto', 'mac_init');
        console.log('[apkscan] Mac hook skip: ' + e);
    }

    // WebView CryptoJS: page-lifecycle inject for runtime crypto & C2 config observation.
    // 回传口径与上面的 javax.crypto.Cipher 路径一致：key / iv / 明文 / 密文按页面内实际字节原样回传
    // （明文、密文各截到 _MAXB 字节以内），不按内容取舍或改写；这里只校验字段格式（hex / base64 / 长度上限）。
    var _CJP='[apkscan-cryptojs]';
    var _CJ_KEY_HEX_MAX=512;                 // key / iv 的 hex 长度上限（256 字节）
    var _CJ_B64_MAX=Math.floor(_MAXB/3)*4;   // 明文 base64 长度上限（_MAXB 以内最大的 3 字节整倍数）
    function _cjHex(v,max){if(typeof v!=='string'||!v||v.length>max||v.length%2!==0||!/^[0-9a-fA-F]+$/.test(v))return null;return v.toLowerCase();}
    function _cjB64(v){if(typeof v!=='string'||!v||v.length>_CJ_B64_MAX||v.length%4!==0||!/^[A-Za-z0-9+\/]+={0,2}$/.test(v))return null;return v;}
    var _CJ_INJ="(function(){try{if(window.__apkscanCJ||!window.CryptoJS||!CryptoJS.AES)return;window.__apkscanCJ=1;var E=CryptoJS.enc||{},KM="+_CJ_KEY_HEX_MAX+",HM="+(_MAXB*2)+",BM="+_CJ_B64_MAX+",T=0;"+
      "function hx(v,m,cut){try{if(!v||typeof v.sigBytes!=='number'||!E.Hex)return null;var h=v.toString(E.Hex);if(typeof h!=='string'||!h)return null;if(h.length>m){if(!cut)return null;T=1;h=h.slice(0,m);}return h;}catch(_){return null;}}"+
      "function b6(v){try{if(v===null||v===undefined||!E.Base64)return null;var w=typeof v==='string'?(E.Utf8?E.Utf8.parse(v):null):(typeof v.sigBytes==='number'?v:null);if(!w)return null;var b=E.Base64.stringify(w);if(typeof b!=='string'||!b)return null;if(b.length>BM){T=1;b=b.slice(0,BM);}return b;}catch(_){return null;}}"+
      "function out(ev,op,k,iv,pt,ct){try{T=0;var p={src:'cryptojs',event:ev,transformation:'CryptoJS.AES',opmode:op,key_hex:hx(k,KM,0),iv_hex:hx(iv,KM,0),plaintext_b64:b6(pt),ciphertext_hex:hx(ct,HM,1)};if(T)p.truncated=1;console.log('[apkscan-cryptojs] '+JSON.stringify(p));}catch(_){}}"+
      "var _e=CryptoJS.AES.encrypt;if(typeof _e==='function'){CryptoJS.AES.encrypt=function(m,k,c){var r=_e.apply(this,arguments);out('encrypt',1,k,(c&&c.iv)||(r&&r.iv),m,r&&r.ciphertext);return r;};}"+
      "var _d=CryptoJS.AES.decrypt;if(typeof _d==='function'){CryptoJS.AES.decrypt=function(t,k,c){var r=_d.apply(this,arguments);var ct=null;try{ct=(t&&t.ciphertext)||((typeof t==='string'&&E.Base64)?E.Base64.parse(t):t);}catch(_){}out('decrypt',2,k,(c&&c.iv)||(t&&t.iv),r,ct);return r;};}}catch(_){}})();";
    function _injectCJ(v){try{if(v&&typeof v.evaluateJavascript==='function')v.evaluateJavascript(_CJ_INJ,null);}catch(_){}}
    function _onCJConsole(raw){try{if(raw===null||raw===undefined)return false;var msg=''+raw;if(msg.indexOf(_CJP)!==0)return false;var body=msg.slice(_CJP.length).trim();if(!body||body.length>_MAXB*4)return true;var p=JSON.parse(body);if(!p||typeof p!=='object'||Array.isArray(p)||p.src!=='cryptojs'||(p.event!=='encrypt'&&p.event!=='decrypt'))return true;if(p.truncated)_coverage.truncated('crypto','events');emit({src:'cryptojs',event:p.event,transformation:'CryptoJS.AES',opmode:p.event==='encrypt'?1:2,key_hex:_cjHex(p.key_hex,_CJ_KEY_HEX_MAX),iv_hex:_cjHex(p.iv_hex,_CJ_KEY_HEX_MAX),plaintext_b64:_cjB64(p.plaintext_b64),ciphertext_hex:_cjHex(p.ciphertext_hex,_MAXB*2),ts:Date.now()});return true;}catch(_){return true;}}

    try {
        var WebView = Java.use('android.webkit.WebView');
        var webViewLoadUrl = WebView.loadUrl.overload('java.lang.String');
        _coverage.attempted('crypto', 'webview_load_url');
        webViewLoadUrl.implementation = function (url) { _coverage.trigger('crypto', 'webview_load_url'); return this.loadUrl(url); };
        _coverage.installed('crypto', 'webview_load_url');
    } catch (e) { _coverage.registrationError('crypto', 'webview_load_url'); }
    try {
        var WVC = Java.use('android.webkit.WebViewClient');
        try { WVC.onPageStarted.overload('android.webkit.WebView','java.lang.String','android.graphics.Bitmap').implementation = function(v,u,f){var r=this.onPageStarted(v,u,f);_injectCJ(v);return r;}; } catch(_){}
        try { WVC.onPageFinished.overload('android.webkit.WebView','java.lang.String').implementation = function(v,u){var r=this.onPageFinished(v,u);_injectCJ(v);return r;}; } catch(_){}
    } catch(_){}
    try {
        var WCC = Java.use('android.webkit.WebChromeClient');
        try { WCC.onConsoleMessage.overload('android.webkit.ConsoleMessage').implementation = function(cm){if(cm){var t=null;try{t=cm.message();}catch(_){}if(_onCJConsole(t))return true;}return this.onConsoleMessage(cm);}; } catch(_){}
        try { WCC.onConsoleMessage.overload('java.lang.String','int','java.lang.String').implementation = function(m,l,s){if(_onCJConsole(m))return;return this.onConsoleMessage(m,l,s);}; } catch(_){}
    } catch(_){}
});
