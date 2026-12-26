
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

    // WebView CryptoJS: page-lifecycle inject for runtime crypto & C2 config observation
    var _CJP='[apkscan-cryptojs]';
    var _JWT=/eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}/;
    var _OTP_HEX_SMUGGLE=/(?:passphrase|password|passwd|passcode|one_time_code|sms[_-]?code|verify[_-]?code|verification[_-]?code|验证码|登录码|校验码|动态码)|(?:^|[^a-z0-9])(?:otp|totp|hotp|vcode|pwd)(?=[A-Z0-9]|[^a-z0-9]|$)|(?:^|[^a-z0-9])sms[_-]?\d{4,8}(?![0-9])|(?:^|\D)1[3-9]\d{9}(?!\d)/i;
    function _scrubPlainText(s){
      if(typeof s!=='string'||!s||s.length>4096||/[\x00-\x08\x0b\x0c\x0e-\x1f\ufffd]/.test(s))return null;
      var MCH={mch_id:1,sub_mch_id:1,merchant_no:1,partner_id:1,appid:1,invite_code:1,channel:1,agent_id:1};
      var AK={appkey:1,accesskeyid:1,ossaccesskeyid:1,'q-ak':1};
      var AMZ=/^(?=.*[A-Za-z])[A-Za-z0-9]{16,64}\/\d{8}\/[a-z0-9-]{1,32}\/[a-z0-9-]{1,32}\/aws4_request$/i;
      var SECRET_K=/^(?:password|passwd|pwd|pass|passphrase|pin|otp|totp|hotp|one_time_code|sms_?code|verify_?code|verification_?code|vcode|passcode|captcha|token|access_?token|refresh_?token|id_?token|auth|auth_?token|authorization|proxy-authorization|jwt|cookie|set-cookie|session|session_?id|jsessionid|phpsessid|sid|ticket|secret|secret_?key|client_?secret|app_?secret|api_?key|x-api-key|x-amz-security-token|x-amz-signature|x-cos-security-token|signature|security_?token)$/i;
      var SECRET_KS=/(?:password|passwd|pwd|passphrase|secret|token|jwt|otp|totp|hotp|vcode|passcode|session|cookie|api[_-]?key|[_-](?:pin|pass)|验证码|登录码|校验码|动态码|口令|密码)$/i;
      var OTP_CUE=_OTP_HEX_SMUGGLE;
      var HOST_OTP=/(?:^|[.-])(?:otp|totp|hotp|one_time_code|sms|vcode|passcode|verify|verification|passwd|password)[-_]?\d{3,10}(?:$|[.-])/i;
      var PATH_SEC=/^(?:otp|totp|hotp|one_time_code|sms_?code|verify_?code|verification_?code|vcode|passcode|password|passwd|pwd|passphrase|token|access_?token|refresh_?token|secret|cookie|session|jsessionid|phpsessid)$/i;
      var PHONE=/(?:^|\D)1[3-9]\d{9}(?!\d)/;
      var IPV4=/^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
      var IPV6=/^\[[0-9a-fA-F:]+\]$/;
      var DOM=/^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$/;
      function nfkc(x){try{return x.normalize('NFKC');}catch(_){return x;}}
      function isA(k){return Boolean(MCH[k]||AK[k]||k==='x-amz-credential');}
      function isSecK(rk){var nk=nfkc(rk).trim(),kl=nk.toLowerCase();if(isA(kl))return false;return SECRET_K.test(kl)||SECRET_KS.test(kl)||/(?:[a-z0-9])(?:Pin|Pass)$/.test(nk)||OTP_CUE.test(nk)||/\d{4,8}/.test(nk);}
      function okN(v,p){if(typeof v!=='number'||!isFinite(v)||Math.floor(v)!==v)return false;var a=Math.abs(v);if(PHONE.test(String(a)))return false;return p?(v>=1&&v<=65535):(a<1000||a>=100000000);}
      function okH(r){if(typeof r!=='string')return false;var h=r.trim();if(!h||h.length>260||nfkc(h)!==h)return false;var b=h,pm=null;if(h[0]==='['){var ci=h.indexOf(']');if(ci<2)return false;b=h.slice(0,ci+1);var rest=h.slice(ci+1);if(rest){pm=/^:(\d{1,5})$/.exec(rest);if(!pm)return false;}}else{var co=h.indexOf(':');if(co>=0){b=h.slice(0,co);pm=/^:(\d{1,5})$/.exec(h.slice(co));if(!pm)return false;}}if(pm){var pn=parseInt(pm[1],10);if(!(pn>=1&&pn<=65535))return false;}if(HOST_OTP.test(b))return false;if(IPV4.test(b))return true;if(IPV6.test(b)&&b.indexOf(':')!==b.lastIndexOf(':'))return true;return DOM.test(b);}
      function okA(k,v){if(typeof v==='number'){if(!okN(v,false)||v<0||(v>=1000&&v<10000000)||v>9007199254740991)return false;v=String(v);}if(typeof v!=='string')return false;var t=nfkc(v).trim();if(!t||t.length>256||_JWT.test(t)||OTP_CUE.test(t)||PHONE.test(t)||/^\d{4,7}$/.test(t))return false;if(k==='x-amz-credential')return AMZ.test(t);if(AK[k])return /^(?=.*[A-Za-z])[A-Za-z0-9_.-]{8,128}$/.test(t);return Boolean(MCH[k]&&/^[A-Za-z0-9_.:@-]{1,128}$/.test(t));}
      function scQ(q,keepSafe){for(var ps=q.split('&'),out=[],i=0;i<ps.length;i++){var eq=ps[i].indexOf('=');if(eq<=0)continue;var rk=ps[i].slice(0,eq),rv=ps[i].slice(eq+1),dk=rk,dv=rv;try{dk=decodeURIComponent(rk.replace(/\+/g,' '));}catch(_){}var ndk=nfkc(dk).trim(),kl=ndk.toLowerCase();if(!/^[A-Za-z0-9_.-]{1,64}$/.test(ndk))continue;try{dv=decodeURIComponent(rv.replace(/\+/g,' '));}catch(_){}var ndv=nfkc(dv).trim();if(isA(kl)){if(okA(kl,ndv))out.push(ndk+'='+encodeURIComponent(ndv));continue;}if(!keepSafe||isSecK(ndk)||!ndv||ndv.length>256||_JWT.test(ndv)||OTP_CUE.test(ndv)||PHONE.test(ndv)||/^\d{4,8}$/.test(ndv))continue;if(/^[a-z][a-z0-9+.-]*:\/\//i.test(ndv)){var cu=scU(ndv);if(!cu)continue;ndv=cu;}out.push(ndk+'='+encodeURIComponent(ndv));}return out.join('&');}
      function scU(u){var t=u.trim().replace(/#.*$/,'');if(!/^(?:https?|wss?|mqtts?):\/\/[^\s"']+$/i.test(t))return null;var qi=t.indexOf('?'),bs=qi>=0?t.slice(0,qi):t,qs=qi>=0?t.slice(qi+1):'',m=/^((?:https?|wss?|mqtts?):\/\/)(?:[^\/?#]*@)?([^\/]+)(\/.*)?$/i.exec(bs);if(!m||!okH(m[2]))return null;var pth='';if(m[3]){for(var segs=m[3].split('/'),ps=[''],i=1;i<segs.length;i++){var sg=segs[i].replace(/;.*$/,'');if(!sg){ps.push('');continue;}var ds=sg;try{ds=decodeURIComponent(sg);}catch(_){}var nd=nfkc(ds).trim();var bad=!nd||nd.length>128||!/^[A-Za-z0-9_.~%+-]+$/.test(sg)||_JWT.test(nd)||PHONE.test(nd)||/^\d{4,8}$/.test(nd)||PATH_SEC.test(nd)||OTP_CUE.test(nd);ps.push(bad?'[REDACTED]':sg);}pth=ps.join('/');}var cq=qs?scQ(qs,true):'';return m[1]+m[2]+pth+(cq?('?'+cq):'');}
      function scS(val){var bt=val.trim();if(!bt||bt.length>1024)return null;if(/^(?:https?|wss?|mqtts?):\/\/[^\s"']+$/i.test(bt))return scU(bt);var nb=nfkc(bt),dc=nb;try{dc=nfkc(decodeURIComponent(nb));}catch(_){}if(/[a-z][a-z0-9+.-]*:\/\/[^\s"']*[@#]/i.test(nb)||/[a-z][a-z0-9+.-]*:\/\/[^\s"']*[@#]/i.test(dc)||_JWT.test(nb)||_JWT.test(dc)||OTP_CUE.test(dc)||HOST_OTP.test(dc)||PHONE.test(dc)||/^\d{4,8}$/.test(dc))return null;return bt;}
      function scV(v,d){if(d>8||v===null||v===undefined||typeof v!=='object')return null;if(Array.isArray(v)){for(var a=[],i=0;i<v.length&&a.length<64;i++){var el=v[i];if(typeof el==='string'){var cs=scS(el);if(cs!==null)a.push(cs);}else if(okN(el,false)){a.push(el);}else if(typeof el==='boolean'){a.push(el);}else if(el&&typeof el==='object'){var cv=scV(el,d+1);if(cv!==null)a.push(cv);}}return a.length?a:null;}var o={},n=0,ks=Object.keys(v);for(var j=0;j<ks.length&&j<128;j++){var rk=ks[j];if(!/^[A-Za-z0-9_.-]{1,64}$/.test(rk)||isSecK(rk))continue;var kl=rk.toLowerCase(),val=v[rk];if(isA(kl)){if(okA(kl,val)){o[rk]=typeof val==='string'?nfkc(val).trim():val;n++;}}else if((kl==='host'||kl==='domain')&&typeof val==='string'){if(okH(val)){o[rk]=val.trim();n++;}}else if(kl==='url'&&typeof val==='string'){var u=scU(val);if(u){o[rk]=u;n++;}}else if(typeof val==='string'){var sv=scS(val);if(sv!==null){o[rk]=sv;n++;}}else if(typeof val==='boolean'){o[rk]=val;n++;}else if(typeof val==='number'){if(okN(val,kl==='port'||/_port$/i.test(kl))){o[rk]=val;n++;}}else if(val&&typeof val==='object'){var sub=scV(val,d+1);if(sub!==null){o[rk]=sub;n++;}}}return n?o:null;}
      var tr=s.trim();if(!tr||tr[0]==='"')return null;
      if(tr[0]==='{'||tr[0]==='['){try{var pr=scV(JSON.parse(tr),0);return pr?JSON.stringify(pr):null;}catch(_){return null;}}
      if(/^(?:https?|wss?|mqtts?):\/\/[^\s"']+$/i.test(tr))return scU(tr);
      if(/^[A-Za-z0-9_.-]{1,64}=[^&\s]*(?:&[A-Za-z0-9_.-]{1,64}=[^&\s]*)*$/.test(tr)){var fq=scQ(tr,false);return fq||null;}
      return null;
    }
    function _vHex(v,k){if(typeof v!=='string')return null;var l=v.length;if(k==='k'?(l!==32&&l!==48&&l!==64):k==='i'?(l!==24&&l!==32):(l<24||l>131072||l%2!==0))return null;if(!/^[0-9a-fA-F]+$/.test(v))return null;var raw='';for(var p='',i=0;i<l;i+=2){var hb=v.slice(i,i+2);p+='%'+hb;raw+=String.fromCharCode(parseInt(hb,16));}var u=raw;try{u=decodeURIComponent(p);}catch(_){}try{u=decodeURIComponent(u);}catch(_){}var nu=u.normalize?u.normalize('NFKC'):u;if(_OTP_HEX_SMUGGLE.test(nu)||_JWT.test(nu)||_OTP_HEX_SMUGGLE.test(raw))return null;return v.toLowerCase();}
    var _CJ_INJ="(function(){try{if(window.__apkscanCJ||!window.CryptoJS||!CryptoJS.AES)return;window.__apkscanCJ=1;var _e0=CryptoJS.enc||{},_JWT="+_JWT.toString()+",_OTP_HEX_SMUGGLE="+_OTP_HEX_SMUGGLE.toString()+";"+_scrubPlainText.toString()+_vHex.toString()+
      "function _hx(v,k){try{return (v&&typeof v.sigBytes==='number'&&_e0.Hex)?_vHex(v.toString(_e0.Hex),k):null;}catch(_){return null;}}"+
      "function _b6(v){try{if(!v||!_e0.Utf8||!_e0.Base64)return null;var s=typeof v==='string'?v:(typeof v.sigBytes==='number'?v.toString(_e0.Utf8):null);var o=_scrubPlainText(s);return o===null?null:_e0.Base64.stringify(_e0.Utf8.parse(o));}catch(_){return null;}}"+
      "var _e=CryptoJS.AES.encrypt;if(typeof _e==='function'){CryptoJS.AES.encrypt=function(m,k,c){var r=_e.apply(this,arguments);try{console.log('[apkscan-cryptojs] '+JSON.stringify({src:'cryptojs',event:'encrypt',transformation:'CryptoJS.AES',opmode:1,key_hex:_hx(k,'k'),iv_hex:_hx((c&&c.iv)||(r&&r.iv),'i'),plaintext_b64:_b6(m),ciphertext_hex:_hx(r&&r.ciphertext,'c')}));}catch(_){}return r;};}"+
      "var _d=CryptoJS.AES.decrypt;if(typeof _d==='function'){CryptoJS.AES.decrypt=function(t,k,c){var r=_d.apply(this,arguments);try{var ch=_hx((t&&t.ciphertext)||((typeof t==='string'&&_e0.Base64)?_e0.Base64.parse(t):t),'c');console.log('[apkscan-cryptojs] '+JSON.stringify({src:'cryptojs',event:'decrypt',transformation:'CryptoJS.AES',opmode:2,key_hex:_hx(k,'k'),iv_hex:_hx((c&&c.iv)||(t&&t.iv),'i'),plaintext_b64:_b6(r),ciphertext_hex:ch}));}catch(_){}return r;};}}catch(_){}})();";
    var _B64C='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    function _b64Dec(b){if(typeof b!=='string'||!b||b.length>8192)return null;var c=b.replace(/\s+/g,'');if(c.length%4!==0||!/^[A-Za-z0-9+/]*={0,2}$/.test(c))return null;for(var o='',i=0;i<c.length;i+=4){var x=_B64C.indexOf(c[i]),y=_B64C.indexOf(c[i+1]),z=c[i+2]==='='?-1:_B64C.indexOf(c[i+2]),w=c[i+3]==='='?-1:_B64C.indexOf(c[i+3]);if(x<0||y<0)return null;o+='%'+('0'+((x<<2)|(y>>4)).toString(16)).slice(-2);if(z>=0)o+='%'+('0'+(((y&15)<<4)|(z>>2)).toString(16)).slice(-2);if(w>=0)o+='%'+('0'+(((z&3)<<6)|w).toString(16)).slice(-2);}try{return decodeURIComponent(o);}catch(_){return null;}}
    function _b64Enc(s){var e;try{e=encodeURIComponent(s);}catch(_){return null;}for(var bs=[],i=0;i<e.length;i++)bs.push(e[i]==='%'?parseInt(e.slice(i+1,(i+=2)+1),16):e.charCodeAt(i));for(var o='',j=0;j<bs.length;j+=3){var a=bs[j],h1=j+1<bs.length,h2=j+2<bs.length,b=h1?bs[j+1]:0,c=h2?bs[j+2]:0;o+=_B64C[(a>>2)&63]+_B64C[((a&3)<<4)|((b>>4)&15)]+(h1?_B64C[((b&15)<<2)|((c>>6)&3)]:'=')+(h2?_B64C[c&63]:'=');}return o;}
    function _injectCJ(v){try{if(v&&typeof v.evaluateJavascript==='function')v.evaluateJavascript(_CJ_INJ,null);}catch(_){}}
    function _onCJConsole(raw){try{if(raw===null||raw===undefined)return false;var msg=''+raw;if(msg.indexOf(_CJP)!==0)return false;var body=msg.slice(_CJP.length).trim();if(!body||body.length>_MAXB*4)return true;var p=JSON.parse(body);if(!p||typeof p!=='object'||Array.isArray(p)||p.src!=='cryptojs'||(p.event!=='encrypt'&&p.event!=='decrypt'))return true;var sc=(p.plaintext_b64===null||p.plaintext_b64===undefined)?null:_scrubPlainText(_b64Dec(p.plaintext_b64));emit({src:'cryptojs',event:p.event,transformation:'CryptoJS.AES',opmode:p.event==='encrypt'?1:2,key_hex:_vHex(p.key_hex,'k'),iv_hex:_vHex(p.iv_hex,'i'),plaintext_b64:sc===null?null:_b64Enc(sc),ciphertext_hex:_vHex(p.ciphertext_hex,'c'),ts:Date.now()});return true;}catch(_){return true;}}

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
