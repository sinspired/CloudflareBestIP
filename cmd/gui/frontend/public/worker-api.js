/* GENERATED FILE. Do not edit directly; edit deploy/proxyip-worker/worker-api.js and tls-client.js. */

/*
 * Modified ProxyIP Worker based on CMLiu/CF-Workers-CheckProxyIP and ToiCF/CF-Workers-CheckProxyIP.
 * Modified by CloudflareBestIP on 2026-12-09: API-only routing, bounded concurrency,
 * detailed stage diagnostics, and integration with the project's resolve/check contract.
 * SPDX-License-Identifier: GPL-3.0-only
 */

import { connect } from "cloudflare:sockets";

/**
 * TLSClientMini copied from ToiCF/CF-Workers-CheckProxyIP (GPL-3.0).
 * Certificate SAN/CN matching adapted from CMLiu/CF-Workers-CheckProxyIP.
 * The TLS handshake is intentionally userland; no node:tls or Socket.startTls.
 */

const e=769,t=771,n=772,r=20,i=21,s=22,a=23,h=1,c=2,o=4,l=8,f=11,u=12,y=13,p=14,w=15,d=16,g=20,k=24,v=0,A=10,S=11,m=13,b=16,C=43,H=45,T=51,E=0,L=new TextEncoder,K=new TextDecoder,P=new Uint8Array(0),U=new Map(Object.entries({TLS_AES_128_GCM_SHA256:{id:4865,keyLen:16,ivLen:12,hash:"SHA-256",tls13:!0},TLS_AES_256_GCM_SHA384:{id:4866,keyLen:32,ivLen:12,hash:"SHA-384",tls13:!0},TLS_CHACHA20_POLY1305_SHA256:{id:4867,keyLen:32,ivLen:12,hash:"SHA-256",tls13:!0,chacha:!0},TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:{id:49199,keyLen:16,ivLen:4,hash:"SHA-256",kex:"ECDHE"},TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:{id:49200,keyLen:32,ivLen:4,hash:"SHA-384",kex:"ECDHE"},TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:{id:52392,keyLen:32,ivLen:12,hash:"SHA-256",kex:"ECDHE",chacha:!0},TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:{id:49195,keyLen:16,ivLen:4,hash:"SHA-256",kex:"ECDHE"},TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:{id:49196,keyLen:32,ivLen:4,hash:"SHA-384",kex:"ECDHE"},TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:{id:52393,keyLen:32,ivLen:12,hash:"SHA-256",kex:"ECDHE",chacha:!0}}).map((([,e])=>[e.id,e]))),I=new Map([[29,"X25519"],[23,"P-256"]]),x=[2052,2053,2054,1025,1281,1537,1027,1283,1539],_=(...e)=>{const t=e=>{const n=[];for(const r of e)r instanceof Uint8Array?n.push(...r):Array.isArray(r)?n.push(...t(r)):"number"==typeof r&&n.push(r);return n};return new Uint8Array(t(e))},B=e=>[e>>8&255,255&e],R=(e,t)=>e[t]<<8|e[t+1],M=(e,t)=>e[t]<<16|e[t+1]<<8|e[t+2],W=(...e)=>{const t=e.filter((e=>e&&e.length>0)),n=t.reduce(((e,t)=>e+t.length),0),r=new Uint8Array(n);let i=0;for(const e of t)r.set(e,i),i+=e.length;return r},D=e=>crypto.getRandomValues(new Uint8Array(e)),N=(e,t)=>{if(!e||!t||e.length!==t.length)return!1;let n=0;for(let r=0;r<e.length;r++)n|=e[r]^t[r];return 0===n},q=e=>"SHA-512"===e?64:"SHA-384"===e?48:32;async function $(e,t,n){const r=await crypto.subtle.importKey("raw",t,{name:"HMAC",hash:e},!1,["sign"]);return new Uint8Array(await crypto.subtle.sign("HMAC",r,n))}async function G(e,t){return new Uint8Array(await crypto.subtle.digest(e,t))}async function V(e,t,n,r,i="SHA-256"){const s=W(L.encode(t),n);let a=new Uint8Array(0),h=s;for(;a.length<r;){h=await $(i,e,h);const t=await $(i,e,W(h,s));a=W(a,t)}return a.slice(0,r)}async function X(e,t,n){return t&&t.length||(t=new Uint8Array(q(e))),$(e,t,n)}async function O(e,t,n,r,i){const s=L.encode("tls13 "+n);return async function(e,t,n,r){const i=q(e),s=Math.ceil(r/i);let a=new Uint8Array(0),h=new Uint8Array(0);for(let r=1;r<=s;r++)h=await $(e,t,W(h,n,[r])),a=W(a,h);return a.slice(0,r)}(e,t,_(B(i),s.length,s,r.length,r),i)}async function F(e="P-256"){if("X25519"===e){const e=await crypto.subtle.generateKey({name:"X25519"},!0,["deriveBits"]);return{keyPair:e,publicKeyRaw:new Uint8Array(await crypto.subtle.exportKey("raw",e.publicKey))}}const t=await crypto.subtle.generateKey({name:"ECDH",namedCurve:e},!0,["deriveBits"]);return{keyPair:t,publicKeyRaw:new Uint8Array(await crypto.subtle.exportKey("raw",t.publicKey))}}async function Y(e,t,n="P-256"){if("X25519"===n){const n=await crypto.subtle.importKey("raw",t,{name:"X25519"},!1,[]);return new Uint8Array(await crypto.subtle.deriveBits({name:"X25519",public:n},e,256))}const r=await crypto.subtle.importKey("raw",t,{name:"ECDH",namedCurve:n},!1,[]),i="P-384"===n?384:"P-521"===n?528:256;return new Uint8Array(await crypto.subtle.deriveBits({name:"ECDH",public:r},e,i))}async function j(e,t,n,r){const i=await crypto.subtle.importKey("raw",e,{name:"AES-GCM"},!1,["encrypt"]);return new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv:t,additionalData:r,tagLength:128},i,n))}async function z(e,t,n,r){const i=await crypto.subtle.importKey("raw",e,{name:"AES-GCM"},!1,["decrypt"]);return new Uint8Array(await crypto.subtle.decrypt({name:"AES-GCM",iv:t,additionalData:r,tagLength:128},i,n))}function J(e,t){return(e<<t|e>>>32-t)>>>0}function Q(e,t,n,r,i){e[t]=e[t]+e[n]>>>0,e[i]=J(e[i]^e[t],16),e[r]=e[r]+e[i]>>>0,e[n]=J(e[n]^e[r],12),e[t]=e[t]+e[n]>>>0,e[i]=J(e[i]^e[t],8),e[r]=e[r]+e[i]>>>0,e[n]=J(e[n]^e[r],7)}function Z(e,t,n){const r=new Uint32Array(16);r[0]=1634760805,r[1]=857760878,r[2]=2036477234,r[3]=1797285236;const i=new DataView(e.buffer,e.byteOffset,e.byteLength);for(let e=0;e<8;e++)r[4+e]=i.getUint32(4*e,!0);r[12]=t;const s=new DataView(n.buffer,n.byteOffset,n.byteLength);r[13]=s.getUint32(0,!0),r[14]=s.getUint32(4,!0),r[15]=s.getUint32(8,!0);const a=new Uint32Array(r);for(let e=0;e<10;e++)Q(a,0,4,8,12),Q(a,1,5,9,13),Q(a,2,6,10,14),Q(a,3,7,11,15),Q(a,0,5,10,15),Q(a,1,6,11,12),Q(a,2,7,8,13),Q(a,3,4,9,14);for(let e=0;e<16;e++)a[e]=a[e]+r[e]>>>0;return new Uint8Array(a.buffer.slice(0))}function ee(e,t,n){const r=new Uint8Array(n.length);let i=1;for(let s=0;s<n.length;s+=64){const a=Z(e,i++,t),h=Math.min(64,n.length-s);for(let e=0;e<h;e++)r[s+e]=n[s+e]^a[e]}return r}function te(e,t){const n=function(e){const t=new Uint8Array(e);return t[3]&=15,t[7]&=15,t[11]&=15,t[15]&=15,t[4]&=252,t[8]&=252,t[12]&=252,t}(e.slice(0,16)),r=e.slice(16,32);let i=[0n,0n,0n,0n,0n];const s=[0x3ffffffn&BigInt(n[0]|n[1]<<8|n[2]<<16|n[3]<<24),0x3ffffffn&BigInt(n[3]>>2|n[4]<<6|n[5]<<14|n[6]<<22),0x3ffffffn&BigInt(n[6]>>4|n[7]<<4|n[8]<<12|n[9]<<20),0x3ffffffn&BigInt(n[9]>>6|n[10]<<2|n[11]<<10|n[12]<<18),0x3ffffffn&BigInt(n[13]|n[14]<<8|n[15]<<16)];for(let e=0;e<t.length;e+=16){const n=t.slice(e,e+16),r=new Uint8Array(17);r.set(n),r[n.length]=1,i[0]+=BigInt(r[0]|r[1]<<8|r[2]<<16|(3&r[3])<<24),i[1]+=BigInt(r[3]>>2|r[4]<<6|r[5]<<14|(15&r[6])<<22),i[2]+=BigInt(r[6]>>4|r[7]<<4|r[8]<<12|(63&r[9])<<20),i[3]+=BigInt(r[9]>>6|r[10]<<2|r[11]<<10|r[12]<<18),i[4]+=BigInt(r[13]|r[14]<<8|r[15]<<16|r[16]<<24);const a=[0n,0n,0n,0n,0n];for(let e=0;e<5;e++)for(let t=0;t<5;t++){const n=e+t;n<5?a[n]+=i[e]*s[t]:a[n-5]+=i[e]*s[t]*5n}let h=0n;for(let e=0;e<5;e++)a[e]+=h,i[e]=0x3ffffffn&a[e],h=a[e]>>26n;i[0]+=5n*h,h=i[0]>>26n,i[0]&=0x3ffffffn,i[1]+=h}let a=i[0]|i[1]<<26n|i[2]<<52n|i[3]<<78n|i[4]<<104n;a=a+r.reduce(((e,t,n)=>e+(BigInt(t)<<BigInt(8*n))),0n)&(1n<<128n)-1n;const h=new Uint8Array(16);for(let e=0;e<16;e++)h[e]=Number(a>>BigInt(8*e)&0xffn);return h}function ne(e,t,n,r){const i=Z(e,0,t).slice(0,32),s=ee(e,t,n),a=(16-r.length%16)%16,h=(16-s.length%16)%16,c=new Uint8Array(r.length+a+s.length+h+16);c.set(r,0),c.set(s,r.length+a);const o=new DataView(c.buffer,r.length+a+s.length+h);o.setBigUint64(0,BigInt(r.length),!0),o.setBigUint64(8,BigInt(s.length),!0);const l=te(i,c);return W(s,l)}function re(e,t,n,r){if(n.length<16)throw new Error("Ciphertext too short");const i=n.slice(-16),s=n.slice(0,-16),a=Z(e,0,t).slice(0,32),h=(16-r.length%16)%16,c=(16-s.length%16)%16,o=new Uint8Array(r.length+h+s.length+c+16);o.set(r,0),o.set(s,r.length+h);const l=new DataView(o.buffer,r.length+h+s.length+c);l.setBigUint64(0,BigInt(r.length),!0),l.setBigUint64(8,BigInt(s.length),!0);const f=te(a,o);let u=0;for(let e=0;e<16;e++)u|=i[e]^f[e];if(0!==u)throw new Error("ChaCha20-Poly1305 authentication failed");return ee(e,t,s)}function ie(e,n,r=t){return _(e,B(r),B(n.length),n)}function se(e,t){return _(e,(e=>[e>>16&255,e>>8&255,255&e])(t.length),t)}class ae{constructor(){this.buffer=new Uint8Array(0)}feed(e){this.buffer=W(this.buffer,e)}next(){if(this.buffer.length<5)return null;const e=this.buffer[0],t=R(this.buffer,1),n=R(this.buffer,3);if(this.buffer.length<5+n)return null;const r=this.buffer.slice(5,5+n);return this.buffer=this.buffer.slice(5+n),{type:e,version:t,length:n,fragment:r}}}class he{constructor(){this.buffer=new Uint8Array(0)}feed(e){this.buffer=W(this.buffer,e)}next(){if(this.buffer.length<4)return null;const e=this.buffer[0],t=M(this.buffer,1);if(this.buffer.length<4+t)return null;const n=this.buffer.slice(4,4+t),r=this.buffer.slice(0,4+t);return this.buffer=this.buffer.slice(4+t),{type:e,length:t,body:n,raw:r}}}function ce(e){let t=0;const r=R(e,t);t+=2;const i=e.slice(t,t+32);t+=32;const s=e[t++],a=e.slice(t,t+s);t+=s;const h=R(e,t);t+=2;const c=e[t++];let o=r,l=null,f=null;if(t<e.length){const n=R(e,t);t+=2;const r=t+n;for(;t+4<=r;){const n=R(e,t);t+=2;const r=R(e,t);t+=2;const i=e.slice(t,t+r);if(t+=r,n===C&&r>=2)o=R(i,0);else if(n===T&&r>=4){const e=R(i,0),t=R(i,2);l={group:e,key:i.slice(4,4+t)}}else n===b&&r>=3&&(f=K.decode(i.slice(3,3+i[2])))}}const u=new Uint8Array([207,33,173,116,229,154,97,17,190,29,140,2,30,101,184,145,194,162,17,22,122,187,140,94,7,158,9,226,200,168,51,156]);return{version:r,serverRandom:i,sessionId:a,cipherSuite:h,compression:c,selectedVersion:o,keyShare:l,alpn:f,isHRR:N(i,u),isTls13:o===n}}function oe(e){let t=0;t++;const n=R(e,t);t+=2;const r=e[t++];return{namedCurve:n,serverPublicKey:e.slice(t,t+r)}}function le(e,t=0){let n=0;if(t){const t=e[n++];n+=t}if(n+3>e.length)return null;const r=M(e,n);if(n+=3,!r||n+3>e.length)return null;const i=M(e,n);return n+=3,i?e.slice(n,n+i):null}function fe(e){const t={alpn:null};let n=2;const r=2+R(e,0);for(;n+4<=r;){const r=R(e,n);n+=2;const i=R(e,n);if(n+=2,r===b&&i>=3){const r=e[n+2];r>0&&n+3+r<=n+i&&(t.alpn=K.decode(e.slice(n+3,n+3+r)))}n+=i}return t}const F0=e=>{if(e=String(e??"").trim(),"["===e[0]&&"]"===e[e.length-1]&&(e=e.slice(1,-1)),!e||e.includes(":"))return"";const t=e.split(".");if(4!==t.length)return e;for(const n of t){if(""===n||n.length>3)return e;let t=0;for(let r=0;r<n.length;r++){const i=n.charCodeAt(r)-48;if(i<0||i>9)return e;t=10*t+i}if(t>255)return e}return""},Z0=e=>e&&1===e[0]&&112===e[1];function ue(e,n,r,{tls13:i=!0,tls12:s=!0,alpn:a=null}={}){n=F0(n);const c=[];i&&c.push(4865,4866,4867),s&&c.push(49199,49200,52392,49195,49196,52393);const o=_(...c.flatMap(B)),l=[_(255,1,0,1,0)];if(n){const e=L.encode(n),t=_(0,B(e.length),e);l.push(_(B(v),B(t.length+2),B(t.length),t))}l.push(_(B(S),0,2,1,0)),l.push(_(B(A),0,6,0,4,0,29,0,23));const f=_(...x.flatMap(B));l.push(_(B(m),B(f.length+2),B(f.length),f));const u=Array.isArray(a)?a.filter(Boolean):a?[a]:[];if(u.length){const e=W(...u.map((e=>{const t=L.encode(e);return _(t.length,t)})));l.push(_(B(b),B(e.length+2),B(e.length),e))}if(i&&r){let e;if(l.push(s?_(B(C),0,5,4,3,4,3,3):_(B(C),0,3,2,3,4)),l.push(_(B(H),0,2,1,1)),r?.x25519&&r?.p256)e=W(_(0,29,B(r.x25519.length),r.x25519),_(0,23,B(r.p256.length),r.p256));else if(r?.x25519)e=_(0,29,B(r.x25519.length),r.x25519);else if(r?.p256)e=_(0,23,B(r.p256.length),r.p256);else{if(!(r instanceof Uint8Array))throw new Error("Invalid keyShares");e=_(0,23,B(r.length),r)}l.push(_(B(T),B(e.length+2),B(e.length),e))}const y=W(...l);return se(h,_(B(t),e,0,B(o.length),o,1,0,B(y.length),y))}const ye=e=>{const t=new Uint8Array(8);return new DataView(t.buffer).setBigUint64(0,e,!1),t},pe=(e,t)=>{const n=e.slice(),r=ye(t);for(let e=0;e<8;e++)n[n.length-8+e]^=r[e];return n},we=(e,t,n,r)=>Promise.all([O(e,t,"key",P,n),O(e,t,"iv",P,r)]);class TlsClient{constructor(e,t={}){if(this.socket=e,this.serverName=t.serverName||"",this.supportTls13=!1!==t.tls13,this.supportTls12=!1!==t.tls12,!this.supportTls13&&!this.supportTls12)throw new Error("At least one TLS version must be enabled");this.alpnProtocols=Array.isArray(t.alpn)?t.alpn:t.alpn?[t.alpn]:null,this.timeout=t.timeout??3e4,this.clientRandom=D(32),this.serverRandom=null,this.handshakeChunks=[],this.handshakeComplete=!1,this.negotiatedAlpn=null,this.cipherSuite=null,this.cipherConfig=null,this.isTls13=!1,this.masterSecret=null,this.handshakeSecret=null,this.clientWriteKey=null,this.serverWriteKey=null,this.clientWriteIv=null,this.serverWriteIv=null,this.clientHandshakeKey=null,this.serverHandshakeKey=null,this.clientHandshakeIv=null,this.serverHandshakeIv=null,this.clientAppKey=null,this.serverAppKey=null,this.clientAppIv=null,this.serverAppIv=null,this.clientSeqNum=0n,this.serverSeqNum=0n,this.recordParser=new ae,this.handshakeParser=new he,this.keyPairs=new Map,this.ecdhKeyPair=null,this.sawCert=!1}recordHandshake(e){this.handshakeChunks.push(e)}transcript(){return 1===this.handshakeChunks.length?this.handshakeChunks[0]:W(...this.handshakeChunks)}getCipherConfig(e){return U.get(e)||null}async readChunk(e){if(!this.timeout)return e.read();let t;const n=e.read(),r=await Promise.race([n,new Promise(e=>t=setTimeout(e,this.timeout,0))]).finally(()=>clearTimeout(t));if(r)return r;try{await e.cancel("TLS read timeout")}catch{}try{await n}catch{}throw new Error("TLS read timeout")}async pr(e,t,n){for(;;){let r;for(;r=this.recordParser.next();)if(await t(r))return;const{value:i,done:s}=await this.readChunk(e);if(s)throw new Error(n);this.recordParser.feed(i)}}async ph(e,t,n){for(let e;e=this.handshakeParser.next();)if(await t(e))return;return this.pr(e,(async e=>{if(e.type===i){if(Z0(e.fragment))return;throw new Error(`TLS Alert: ${e.fragment[1]}`)}if(e.type===s){this.handshakeParser.feed(e.fragment);for(let e;e=this.handshakeParser.next();)if(await t(e))return 1}}),n)}async acceptCertificate(e){if(!e?.length)throw new Error("Empty certificate");this.sawCert=!0}async handshake(){const[t,n]=await Promise.all([F("P-256"),F("X25519")]);this.keyPairs=new Map([[23,t],[29,n]]),this.ecdhKeyPair=t.keyPair;const r=this.socket.readable.getReader(),i=this.socket.writable.getWriter();try{const a=ue(this.clientRandom,this.serverName,{x25519:n.publicKeyRaw,p256:t.publicKeyRaw},{tls13:this.supportTls13,tls12:this.supportTls12,alpn:this.alpnProtocols});this.recordHandshake(a),await i.write(ie(s,a,e));const h=await this.receiveServerHello(r);if(h.isHRR)throw new Error("HelloRetryRequest is not supported by TLSClientMini");if(h.keyShare?.group&&this.keyPairs.has(h.keyShare.group)){const e=this.keyPairs.get(h.keyShare.group);this.ecdhKeyPair=e.keyPair}h.isTls13?await this.handshakeTls13(r,i,h):await this.handshakeTls12(r,i),this.handshakeComplete=!0}finally{r.releaseLock(),i.releaseLock()}}async receiveServerHello(e){for(;;){const{value:t,done:n}=await this.readChunk(e);if(n)throw new Error("Connection closed waiting for ServerHello");let r;for(this.recordParser.feed(t);r=this.recordParser.next();){if(r.type===i){if(Z0(r.fragment))continue;throw new Error(`TLS Alert: level=${r.fragment[0]}, desc=${r.fragment[1]}`)}if(r.type!==s)continue;let e;for(this.handshakeParser.feed(r.fragment);e=this.handshakeParser.next();){if(e.type!==c)continue;this.recordHandshake(e.raw);const t=ce(e.body);if(this.serverRandom=t.serverRandom,this.cipherSuite=t.cipherSuite,this.cipherConfig=this.getCipherConfig(t.cipherSuite),this.isTls13=t.isTls13,this.negotiatedAlpn=t.alpn||null,!this.cipherConfig)throw new Error(`Unsupported cipher suite: 0x${t.cipherSuite.toString(16)}`);return t}}}}async handshakeTls12(e,t){let n=null,a=!1;if(await this.ph(e,(async e=>{switch(e.type){case f:{this.recordHandshake(e.raw);const t=le(e.body,1);if(!t)throw new Error("Missing TLS 1.2 certificate");await this.acceptCertificate(t);break}case u:this.recordHandshake(e.raw),n=oe(e.body);break;case p:return this.recordHandshake(e.raw),a=!0,1;case y:throw new Error("Client certificate is not supported");default:this.recordHandshake(e.raw)}}),"Connection closed during TLS 1.2 handshake"),!this.sawCert)throw new Error("Missing TLS 1.2 leaf certificate");if(!n)throw new Error("Missing TLS 1.2 ServerKeyExchange");const h=I.get(n.namedCurve);if(!h)throw new Error(`Unsupported named curve: 0x${n.namedCurve.toString(16)}`);const c=this.keyPairs.get(n.namedCurve);if(!c)throw new Error(`Missing key pair for curve: 0x${n.namedCurve.toString(16)}`);const o=await Y(c.keyPair.privateKey,n.serverPublicKey,h),l=se(d,_(c.publicKeyRaw.length,c.publicKeyRaw));this.recordHandshake(l);const w=this.cipherConfig.hash;this.masterSecret=await V(o,"master secret",W(this.clientRandom,this.serverRandom),48,w);const k=this.cipherConfig.keyLen,v=this.cipherConfig.ivLen,A=await V(this.masterSecret,"key expansion",W(this.serverRandom,this.clientRandom),2*k+2*v,w);this.clientWriteKey=A.slice(0,k),this.serverWriteKey=A.slice(k,2*k),this.clientWriteIv=A.slice(2*k,2*k+v),this.serverWriteIv=A.slice(2*k+v,2*k+2*v),await t.write(ie(s,l)),await t.write(ie(r,_(1)));const S=await V(this.masterSecret,"client finished",await G(w,this.transcript()),12,w),m=se(g,S);this.recordHandshake(m),await t.write(ie(s,await this.encryptTls12(m,s)));let b=!1;await this.pr(e,(async e=>{if(e.type===i){if(Z0(e.fragment))return;throw new Error(`TLS Alert: ${e.fragment[1]}`)}if(e.type===r)return void(b=!0);if(e.type!==s||!b)return;const t=await this.decryptTls12(e.fragment,s);if(t[0]!==g)return;const n=M(t,1),a=t.slice(4,4+n),h=await V(this.masterSecret,"server finished",await G(w,this.transcript()),12,w);if(!N(a,h))throw new Error("TLS 1.2 server Finished verify failed");return 1}),"Connection closed waiting for TLS 1.2 Finished")}async handshakeTls13(e,t,n){const h=I.get(n.keyShare?.group);if(!h||!n.keyShare?.key?.length)throw new Error("Missing TLS 1.3 key_share");const c=this.cipherConfig.hash,o=q(c),u=this.cipherConfig.keyLen,p=this.cipherConfig.ivLen,d=await Y(this.ecdhKeyPair.privateKey,n.keyShare.key,h),k=await X(c,null,new Uint8Array(o)),v=await O(c,k,"derived",await G(c,P),o);this.handshakeSecret=await X(c,v,d);const A=await G(c,this.transcript()),S=await O(c,this.handshakeSecret,"c hs traffic",A,o),m=await O(c,this.handshakeSecret,"s hs traffic",A,o);[this.clientHandshakeKey,this.clientHandshakeIv]=await we(c,S,u,p),[this.serverHandshakeKey,this.serverHandshakeIv]=await we(c,m,u,p);const b=await O(c,m,"finished",P,o);let C=!1;const H=async e=>{switch(e.type){case l:{const t=fe(e.body);t.alpn&&(this.negotiatedAlpn=t.alpn),this.recordHandshake(e.raw);break}case f:{const t=le(e.body);if(!t)throw new Error("Missing TLS 1.3 certificate");await this.acceptCertificate(t),this.recordHandshake(e.raw);break}case y:throw new Error("Client certificate is not supported");case w:this.recordHandshake(e.raw);break;case g:{const t=await $(c,b,await G(c,this.transcript()));if(!N(t,e.body))throw new Error("TLS 1.3 server Finished verify failed");this.recordHandshake(e.raw),C=!0;break}default:this.recordHandshake(e.raw)}};await this.pr(e,(async e=>{if(e.type===r||e.type===s)return;if(e.type===i){if(Z0(e.fragment))return;throw new Error(`TLS Alert: ${e.fragment[1]}`)}if(e.type!==a)return;const t=await this.decryptTls13Handshake(e.fragment),n=t[t.length-1],h=t.slice(0,-1);if(n===s){this.handshakeParser.feed(h);for(let e;e=this.handshakeParser.next();)if(await H(e),C)return 1}}),"Connection closed during TLS 1.3 handshake");const T=await G(c,this.transcript()),E=await O(c,this.handshakeSecret,"derived",await G(c,P),o),L=await X(c,E,new Uint8Array(o)),K=await O(c,L,"c ap traffic",T,o),U=await O(c,L,"s ap traffic",T,o);[this.clientAppKey,this.clientAppIv]=await we(c,K,u,p),[this.serverAppKey,this.serverAppIv]=await we(c,U,u,p);const x=await O(c,S,"finished",P,o),_=await $(c,x,await G(c,this.transcript())),B=se(g,_);this.recordHandshake(B),await t.write(ie(a,await this.encryptTls13Handshake(W(B,[s])))),this.clientSeqNum=0n,this.serverSeqNum=0n}async encryptTls12(e,n){const r=this.clientSeqNum++,i=ye(r),s=W(i,[n],B(t),B(e.length));if(this.cipherConfig.chacha){const t=pe(this.clientWriteIv,r);return ne(this.clientWriteKey,t,e,s)}const a=D(8);return W(a,await j(this.clientWriteKey,W(this.clientWriteIv,a),e,s))}async decryptTls12(e,n){const r=this.serverSeqNum++,i=ye(r);if(this.cipherConfig.chacha){const s=pe(this.serverWriteIv,r);return re(this.serverWriteKey,s,e,W(i,[n],B(t),B(e.length-16)))}const s=e.slice(0,8),a=e.slice(8);return z(this.serverWriteKey,W(this.serverWriteIv,s),a,W(i,[n],B(t),B(a.length-16)))}async encryptTls13Handshake(e){const t=pe(this.clientHandshakeIv,this.clientSeqNum++),n=_(a,3,3,B(e.length+16));return this.cipherConfig.chacha?ne(this.clientHandshakeKey,t,e,n):j(this.clientHandshakeKey,t,e,n)}async decryptTls13Handshake(e){const t=pe(this.serverHandshakeIv,this.serverSeqNum++),n=_(a,3,3,B(e.length)),r=await(this.cipherConfig.chacha?re(this.serverHandshakeKey,t,e,n):z(this.serverHandshakeKey,t,e,n));let i=r.length-1;for(;i>=0&&!r[i];)i--;return i<0?P:r.slice(0,i+1)}async encryptTls13(e){const t=W(e,[a]),n=pe(this.clientAppIv,this.clientSeqNum++),r=_(a,3,3,B(t.length+16));return this.cipherConfig.chacha?ne(this.clientAppKey,n,t,r):j(this.clientAppKey,n,t,r)}async decryptTls13(e){const t=pe(this.serverAppIv,this.serverSeqNum++),n=_(a,3,3,B(e.length)),r=this.cipherConfig.chacha?await re(this.serverAppKey,t,e,n):await z(this.serverAppKey,t,e,n);let i=r.length-1;for(;i>=0&&!r[i];)i--;return i<0?{data:P,type:0}:{data:r.slice(0,i),type:r[i]}}async write(e){if(!this.handshakeComplete)throw new Error("Handshake not complete");const t=this.socket.writable.getWriter();try{this.isTls13?await t.write(ie(a,await this.encryptTls13(e))):await t.write(ie(a,await this.encryptTls12(e,a)))}finally{t.releaseLock()}}async read(){for(;;){let e;for(;e=this.recordParser.next();){if(e.type===i){if(e.fragment[1]===E)return null;throw new Error(`TLS Alert: ${e.fragment[1]}`)}if(e.type!==a)continue;if(!this.isTls13)return this.decryptTls12(e.fragment,a);const{data:t,type:n}=await this.decryptTls13(e.fragment);if(n===a)return t;if(n===i){if(t[1]===E)return null;throw new Error(`TLS Alert: ${t[1]}`)}if(n!==s)continue;let r;for(this.handshakeParser.feed(t);r=this.handshakeParser.next();)if(r.type!==o&&r.type===k)throw new Error("TLS 1.3 KeyUpdate is not supported by TLSClientMini")}const t=this.socket.readable.getReader();try{const{value:e,done:n}=await this.readChunk(t);if(n)return null;this.recordParser.feed(e)}finally{t.releaseLock()}}}close(){this.socket.close()}}

// Certificate-name validation adapted from CMLiu/CF-Workers-CheckProxyIP.
// Only SAN/CN hostname matching is enforced. Trust chain, signature, CT/OCSP,
// and validity dates are deliberately not checked, matching the upstream probe.
const TLS_CERTIFICATE_MESSAGE_TYPE = 11;
const X509_OID_COMMON_NAME = "550403";
const X509_OID_SUBJECT_ALT_NAME = "551d11";
const X509_DECODER = new TextDecoder();

function readDerTlv(buf, offset) {
  if (!buf || offset < 0 || offset + 2 > buf.length) return null;
  const tag = buf[offset];
  let pos = offset + 1;
  let length = buf[pos++];
  if (length & 0x80) {
    const count = length & 0x7f;
    if (!count || count > 4 || pos + count > buf.length) return null;
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + buf[pos++];
  }
  if (pos + length > buf.length) return null;
  return { tag, start: pos, end: pos + length, value: buf.subarray(pos, pos + length) };
}
function listDerChildren(buf, tlv) {
  const children = [];
  if (!tlv) return children;
  let offset = tlv.start;
  while (offset < tlv.end) {
    const child = readDerTlv(buf, offset);
    if (!child || child.end <= offset) break;
    children.push(child);
    offset = child.end;
  }
  return children;
}
function derOidHex(bytes) {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}
function decodeDerText(bytes) {
  try {
    return X509_DECODER.decode(bytes).replace(/\u0000+$/g, "").trim();
  } catch {
    let text = "";
    for (const byte of bytes) text += String.fromCharCode(byte);
    return text.trim();
  }
}
function parseX509CommonName(buf, nameTlv) {
  for (const rdnSet of listDerChildren(buf, nameTlv)) {
    if (rdnSet.tag !== 0x31) continue;
    for (const attribute of listDerChildren(buf, rdnSet)) {
      if (attribute.tag !== 0x30) continue;
      const parts = listDerChildren(buf, attribute);
      if (parts.length < 2 || derOidHex(parts[0].value) !== X509_OID_COMMON_NAME) continue;
      const commonName = decodeDerText(parts[1].value);
      if (commonName) return commonName;
    }
  }
  return "";
}
function parseX509Certificate(buf, offset) {
  const root = readDerTlv(buf, offset);
  if (!root || root.tag !== 0x30) return null;
  const certificate = listDerChildren(buf, root);
  if (certificate.length < 3 || certificate[0].tag !== 0x30 || certificate[1].tag !== 0x30 || certificate[2].tag !== 0x03) return null;
  const tbs = listDerChildren(buf, certificate[0]);
  if (tbs.length < 6) return null;
  let index = tbs[0].tag === 0xa0 ? 1 : 0;
  if (!tbs[index] || tbs[index++].tag !== 0x02) return null;
  if (!tbs[index] || tbs[index++].tag !== 0x30) return null;
  const issuer = tbs[index++], validity = tbs[index++], subject = tbs[index++], spki = tbs[index++];
  if (![issuer, validity, subject, spki].every(item => item && item.tag === 0x30)) return null;
  if (listDerChildren(buf, validity).length < 2) return null;
  const info = { commonName: parseX509CommonName(buf, subject), dnsNames: [] };
  for (let i = index; i < tbs.length; i++) {
    if (tbs[i].tag !== 0xa3) continue;
    const extensionList = listDerChildren(buf, tbs[i])[0];
    if (!extensionList) continue;
    for (const extension of listDerChildren(buf, extensionList)) {
      if (extension.tag !== 0x30) continue;
      const fields = listDerChildren(buf, extension);
      if (fields.length < 2 || derOidHex(fields[0].value) !== X509_OID_SUBJECT_ALT_NAME) continue;
      const extensionValue = fields[fields.length - 1];
      if (extensionValue.tag !== 0x04) continue;
      const generalNames = readDerTlv(extensionValue.value, 0);
      if (!generalNames || generalNames.tag !== 0x30) continue;
      for (const name of listDerChildren(extensionValue.value, generalNames)) {
        if (name.tag !== 0x82) continue;
        const dnsName = decodeDerText(name.value);
        if (dnsName) info.dnsNames.push(dnsName);
      }
    }
  }
  return info.commonName || info.dnsNames.length ? info : null;
}
function parseTlsCertificateMessage(body, isTls13) {
  if (!body || body.length < 8) return null;
  const listOffset = isTls13 ? 1 + body[0] : 0;
  if (listOffset + 6 > body.length) return null;
  const listLength = (body[listOffset] << 16) | (body[listOffset + 1] << 8) | body[listOffset + 2];
  const certLength = (body[listOffset + 3] << 16) | (body[listOffset + 4] << 8) | body[listOffset + 5];
  const certOffset = listOffset + 6;
  if (!listLength || !certLength || certOffset + certLength > body.length) return null;
  return parseX509Certificate(body, certOffset);
}
function normalizeHostName(raw) {
  return String(raw ?? "").trim().toLowerCase().replace(/\.+$/, "");
}
function isIpLiteralHost(host) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(":");
}
function hostNameMatchesPattern(host, pattern) {
  const candidate = normalizeHostName(pattern);
  if (!candidate) return false;
  if (candidate === host) return true;
  if (!candidate.startsWith("*.")) return false;
  const suffix = candidate.slice(1);
  if (!host.endsWith(suffix)) return false;
  const label = host.slice(0, host.length - suffix.length);
  return Boolean(label) && !label.includes(".");
}
function certificateMatchesHost(certificate, serverName) {
  if (!certificate) return false;
  const host = normalizeHostName(serverName);
  if (!host || isIpLiteralHost(host)) return false;
  const patterns = certificate.dnsNames.slice();
  if (!patterns.length && /^[a-z0-9*._-]+$/i.test(certificate.commonName)) patterns.push(certificate.commonName);
  if (!patterns.length) return false;
  return patterns.some(pattern => hostNameMatchesPattern(host, pattern));
}
function describeCertificateNames(certificate) {
  const names = certificate.dnsNames.slice();
  if (!names.length && certificate.commonName) names.push(certificate.commonName);
  return names.length ? names.join(", ") : "无";
}
class CertificateCheckingTlsClient extends TlsClient {
  constructor(socket, options = {}) {
    super(socket, options);
    this.certificateMessageBody = null;
    const parser = this.handshakeParser;
    if (parser && typeof parser.next === "function") {
      const originalNext = parser.next.bind(parser);
      parser.next = () => {
        const message = originalNext();
        if (message && message.type === TLS_CERTIFICATE_MESSAGE_TYPE && message.body) this.certificateMessageBody = message.body;
        return message;
      };
    }
  }
  async acceptCertificate(certificate) {
    await super.acceptCertificate(certificate);
    const leaf = parseTlsCertificateMessage(this.certificateMessageBody, this.isTls13 === true);
    if (!leaf) throw new Error(`无法解析 ${this.serverName} 的 TLS 叶子证书`);
    if (!certificateMatchesHost(leaf, this.serverName)) {
      throw new Error(`证书与 ${this.serverName} 不匹配（证书 SAN/CN: ${describeCertificateNames(leaf)}）`);
    }
  }
}

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Token",
  "Access-Control-Max-Age": "86400",
};

const CHECK_BATCH_LIMIT = 12;
// Keep each invocation at six outbound sockets at most (3 candidates x 2 probes).
const CHECK_CONCURRENCY = 3;
const RESOLVE_BATCH_LIMIT = 15;
const MAX_BODY_BYTES = 64 * 1024;
const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_READ_LIMIT = 64 * 1024;
const DNS_ENDPOINT = "https://cloudflare-dns.com/dns-query";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const HEADER_SEPARATOR = "\r\n\r\n";

// Both endpoints are tested independently. A successful result requires a
// real TCP connection to the candidate IP, a TLS handshake with explicit SNI,
// and valid JSON containing the observed exit IP.
const PROBE_TARGETS = [
  ["ipv4", "ipv4.090227.xyz", "/"],
  ["ipv6", "ipv6.090227.xyz", "/"],
].map(([name, host, path]) => ({
  name,
  host,
  request: encoder.encode(
    `GET ${path} HTTP/1.1\r\nHost: ${host}\r\nAccept: application/json, text/plain, */*\r\nAccept-Language: en-US,en;q=0.9\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n`,
  ),
}));

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS,
      ...headers,
    },
  });
}

function readToken(request, url) {
  const authorization = request.headers.get("Authorization") || "";
  const bearer = authorization.match(/^Bearer\s+(.+)$/i);
  return (bearer?.[1] || request.headers.get("X-API-Token") || url.searchParams.get("token") || "").trim();
}

async function readBoundedJSON(request) {
  const reader = request.body?.getReader();
  if (!reader) return { body: {} };

  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BODY_BYTES) {
        await reader.cancel();
        return { error: `request body exceeds ${MAX_BODY_BYTES / 1024} KiB` };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    return { body: bytes.length ? JSON.parse(decoder.decode(bytes)) : {} };
  } catch {
    return { error: "Invalid JSON body" };
  }
}

function parseIPv4(address) {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map(part => /^(0|[1-9]\d{0,2})$/.test(part) ? Number(part) : -1);
  return octets.some(value => value < 0 || value > 255) ? null : octets;
}

function parseIPv6(address) {
  let value = address.toLowerCase();
  if (!value.includes(":") || value.includes("%")) return null;

  if (value.includes(".")) {
    const lastColon = value.lastIndexOf(":");
    if (lastColon < 0) return null;
    const ipv4 = parseIPv4(value.slice(lastColon + 1));
    if (!ipv4) return null;
    value = `${value.slice(0, lastColon)}:${((ipv4[0] << 8) | ipv4[1]).toString(16)}:${((ipv4[2] << 8) | ipv4[3]).toString(16)}`;
  }

  if ((value.match(/::/g) || []).length > 1) return null;
  const compressed = value.includes("::");
  const [leftText, rightText = ""] = compressed ? value.split("::") : [value, ""];
  const left = leftText ? leftText.split(":") : [];
  const right = rightText ? rightText.split(":") : [];
  const missing = 8 - left.length - right.length;
  if (compressed ? missing < 1 : missing !== 0) return null;

  const parts = compressed ? [...left, ...Array(missing).fill("0"), ...right] : left;
  if (parts.length !== 8) return null;
  const groups = parts.map(part => /^[0-9a-f]{1,4}$/.test(part) ? Number.parseInt(part, 16) : -1);
  return groups.some(group => group < 0) ? null : groups;
}

function parseCandidate(input) {
  const value = String(input || "").trim();
  if (!value || value.length > 128) return null;

  if (value.startsWith("[")) {
    const match = /^\[([0-9a-fA-F:.]+)\]:(\d{1,5})$/.exec(value);
    if (!match || !parseIPv6(match[1])) return null;
    const port = Number(match[2]);
    return port >= 1 && port <= 65535 ? { raw: value, host: match[1], port } : null;
  }

  const separator = value.lastIndexOf(":");
  if (separator <= 0 || value.indexOf(":") !== separator) return null;
  const host = value.slice(0, separator);
  const portText = value.slice(separator + 1);
  if (!/^\d{1,5}$/.test(portText) || !parseIPv4(host)) return null;
  const port = Number(portText);
  return port >= 1 && port <= 65535 ? { raw: value, host, port } : null;
}

function isGloballyRoutableCandidate(input) {
  const candidate = parseCandidate(input);
  if (!candidate) return false;

  const ipv4 = parseIPv4(candidate.host);
  if (ipv4) {
    const [a, b, c, d] = ipv4;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99))) return false;
    if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    if (a === 255 && b === 255 && c === 255 && d === 255) return false;
    return true;
  }

  const ipv6 = parseIPv6(candidate.host);
  if (!ipv6) return false;
  const [first, second, third] = ipv6;
  if (first < 0x2000 || first > 0x3fff) return false;
  if (first === 0x2002 || first === 0x3fff) return false;
  if (first === 0x2001) {
    if (second <= 0x01ff) return false;
    if (second === 0x0002 && third === 0x0000) return false;
    if ((second & 0xfff0) === 0x0010 || (second & 0xfff0) === 0x0020) return false;
    if (second === 0x0db8) return false;
  }
  return true;
}

function parseTarget(input) {
  let value = String(input || "").split("#", 1)[0].trim();
  if (!value) return null;

  if (value.startsWith("[")) {
    const match = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(value);
    if (!match || !parseIPv6(match[1])) return null;
    const port = match[2] ? Number(match[2]) : 443;
    return port >= 1 && port <= 65535 ? { host: match[1], port, ipv6: true } : null;
  }

  if (parseIPv6(value)) return { host: value, port: 443, ipv6: true };

  const colon = value.lastIndexOf(":");
  if (colon > 0 && value.indexOf(":") === colon) {
    const portText = value.slice(colon + 1);
    if (/^\d{1,5}$/.test(portText)) {
      const port = Number(portText);
      if (port < 1 || port > 65535) return null;
      value = value.slice(0, colon);
      if (parseIPv4(value)) return { host: value, port, ipv6: false };
      if (!isValidHostname(value)) return null;
      return { host: value, port, ipv6: false };
    }
  }

  if (parseIPv4(value)) return { host: value, port: 443, ipv6: false };
  if (!isValidHostname(value)) return null;
  return { host: value, port: 443, ipv6: false };
}

function isValidHostname(value) {
  if (value.endsWith(".")) value = value.slice(0, -1);
  if (!value || value.length > 253 || value.includes("..")) return false;
  return value.split(".").every(label =>
    label.length > 0 && label.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label)
  );
}

function formatCandidate(host, port, ipv6 = false) {
  return `${ipv6 ? `[${host}]` : host}:${port}`;
}

function uniqueStrings(values) {
  const seen = new Set();
  return values.filter(value => {
    if (seen.has(value)) return false;
    seen.add(value);
    return true;
  });
}

function normalizeTXT(value) {
  const text = String(value || "").trim();
  return text.startsWith('"') && text.endsWith('"')
    ? text.slice(1, -1).replace(/\\"/g, '"')
    : text.replace(/\\"/g, '"');
}

async function dohQuery(name, type) {
  const url = `${DNS_ENDPOINT}?name=${encodeURIComponent(name)}&type=${type}`;
  const response = await fetch(url, { headers: { Accept: "application/dns-json" } });
  if (!response.ok) return [];
  const payload = await response.json();
  return Array.isArray(payload.Answer) ? payload.Answer : [];
}

async function resolveTarget(input) {
  const target = parseTarget(input);
  if (!target) throw new Error("invalid target; expected IP, hostname, or IP:PORT");

  if (parseIPv4(target.host) || parseIPv6(target.host)) {
    const candidate = formatCandidate(target.host, target.port, target.ipv6);
    return isGloballyRoutableCandidate(candidate) ? [candidate] : [];
  }

  const [txtRecords, aRecords, aaaaRecords] = await Promise.all([
    dohQuery(target.host, "TXT").catch(() => []),
    dohQuery(target.host, "A").catch(() => []),
    dohQuery(target.host, "AAAA").catch(() => []),
  ]);

  const candidates = [];
  for (const record of txtRecords) {
    if (record.type !== 16 || typeof record.data !== "string") continue;
    for (const value of normalizeTXT(record.data).split(/[\s,]+/)) {
      const resolved = parseTarget(value);
      if (!resolved) continue;
      const candidate = formatCandidate(resolved.host, resolved.port, resolved.ipv6);
      if (isGloballyRoutableCandidate(candidate)) candidates.push(candidate);
    }
  }
  for (const record of aRecords) {
    if (record.type !== 1 || !parseIPv4(String(record.data || ""))) continue;
    const candidate = `${record.data}:${target.port}`;
    if (isGloballyRoutableCandidate(candidate)) candidates.push(candidate);
  }
  for (const record of aaaaRecords) {
    if (record.type !== 28 || !parseIPv6(String(record.data || ""))) continue;
    const candidate = `[${record.data}]:${target.port}`;
    if (isGloballyRoutableCandidate(candidate)) candidates.push(candidate);
  }

  const results = uniqueStrings(candidates);
  if (!results.length) throw new Error("could not resolve public IP candidates");
  return results;
}

function withTimeout(promise, timeoutMs, label) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${label} timeout after ${timeoutMs}ms`)), timeoutMs);
    }),
  ]).finally(() => clearTimeout(timer));
}

function concatBytes(chunks) {
  const length = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.length;
  }
  return result;
}

function indexOfBytes(bytes, needle, start = 0) {
  outer: for (let i = start; i <= bytes.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (bytes[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function decodeChunkedBody(body) {
  const chunks = [];
  let offset = 0;
  while (offset < body.length) {
    const lineEnd = indexOfBytes(body, Uint8Array.of(13, 10), offset);
    if (lineEnd < 0) return null;
    const sizeText = decoder.decode(body.subarray(offset, lineEnd)).split(";", 1)[0].trim();
    const size = Number.parseInt(sizeText, 16);
    if (!Number.isFinite(size) || size < 0) return null;
    const bodyStart = lineEnd + 2;
    if (size === 0) return concatBytes(chunks);
    const bodyEnd = bodyStart + size;
    if (bodyEnd + 2 > body.length) return null;
    chunks.push(body.subarray(bodyStart, bodyEnd));
    offset = bodyEnd + 2;
  }
  return null;
}

function hasCompleteHTTPResponse(raw) {
  const separator = indexOfBytes(raw, encoder.encode(HEADER_SEPARATOR));
  if (separator < 0) return false;
  const headerText = decoder.decode(raw.subarray(0, separator));
  const headers = {};
  for (const line of headerText.split("\r\n").slice(1)) {
    const colon = line.indexOf(":");
    if (colon > 0) headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
  }
  const body = raw.subarray(separator + HEADER_SEPARATOR.length);
  if (headers["content-length"] !== undefined) {
    const length = Number(headers["content-length"]);
    return Number.isSafeInteger(length) && length >= 0 && body.length >= length;
  }
  if (/\bchunked\b/i.test(headers["transfer-encoding"] || "")) {
    return indexOfBytes(body, encoder.encode("0\r\n\r\n")) >= 0;
  }
  return false;
}

function parseHTTPResponse(raw) {
  const separator = indexOfBytes(raw, encoder.encode(HEADER_SEPARATOR));
  if (separator < 0) throw new Error("invalid HTTP response headers");

  const headerText = decoder.decode(raw.subarray(0, separator));
  const lines = headerText.split("\r\n");
  const statusMatch = /^HTTP\/\d(?:\.\d)?\s+(\d{3})/.exec(lines[0] || "");
  const statusCode = statusMatch ? Number(statusMatch[1]) : 0;
  if (!statusCode) throw new Error("invalid HTTP status line");

  const headers = {};
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
  }

  let body = raw.subarray(separator + HEADER_SEPARATOR.length);
  if (/\bchunked\b/i.test(headers["transfer-encoding"] || "")) {
    body = decodeChunkedBody(body);
    if (!body) throw new Error("incomplete chunked HTTP response");
  } else if (headers["content-length"] !== undefined) {
    const length = Number(headers["content-length"]);
    if (!Number.isSafeInteger(length) || length < 0 || body.length < length) {
      throw new Error("incomplete HTTP response body");
    }
    body = body.subarray(0, length);
  }

  return { statusCode, body: decoder.decode(body) };
}

function getExitIP(payload) {
  const value = payload?.ip ?? payload?.ipAddress;
  if (typeof value !== "string") return "";
  const ip = value.trim();
  return isGloballyRoutableIP(ip) ? ip : "";
}

function getIPFamily(ip) {
  if (parseIPv4(ip)) return "ipv4";
  if (parseIPv6(ip)) return "ipv6";
  return "";
}

function isGloballyRoutableIP(ip) {
  if (parseIPv4(ip)) return isGloballyRoutableCandidate(`${ip}:443`);
  if (parseIPv6(ip)) return isGloballyRoutableCandidate(`[${ip}]:443`);
  return false;
}

async function probeTarget(candidate, target, timeoutMs, readLimit) {
  let socket = null;
  let tlsClient = null;
  let stage = "tcp_connect";
  let connectMs = null;
  let tlsMs = null;
  let httpMs = null;
  let statusCode = null;
  let stageStartedAt = performance.now();
  const result = (ok, error = null, exit = null) => ({
    candidate: candidate.raw,
    stage,
    connect_ms: connectMs,
    tls_ms: tlsMs,
    http_ms: httpMs,
    status_code: statusCode,
    ok,
    error,
    exit,
  });

  try {
    // Same transport as CMLiu: raw Cloudflare Socket + userland TLSClient.
    // This preserves explicit SNI and avoids node:tls / startTls differences.
    const hostAddr = candidate.host.includes(":") ? `[${candidate.host}]` : candidate.host;
    socket = connect({ hostname: hostAddr, port: candidate.port });
    await withTimeout(socket.opened, timeoutMs, "tcp connect");
    connectMs = Math.round(performance.now() - stageStartedAt);

    stage = "tls_handshake";
    stageStartedAt = performance.now();
    tlsClient = new CertificateCheckingTlsClient(socket, {
      serverName: target.host,
      timeout: timeoutMs,
    });
    await withTimeout(tlsClient.handshake(), timeoutMs, "tls handshake");
    tlsMs = Math.round(performance.now() - stageStartedAt);

    stage = "http_write";
    stageStartedAt = performance.now();
    await withTimeout(tlsClient.write(target.request), timeoutMs, "http write");

    stage = "http_read";
    const chunks = [];
    let total = 0;
    for (; total < readLimit;) {
      const chunk = (await withTimeout(tlsClient.read(), timeoutMs, "http read"))
        ?.subarray(0, readLimit - total);
      if (!chunk?.length) break;
      chunks.push(chunk);
      total += chunk.length;
      if (hasCompleteHTTPResponse(concatBytes(chunks))) break;
    }
    const raw = concatBytes(chunks);
    httpMs = Math.round(performance.now() - stageStartedAt);
    if (!raw.length) return result(false, "empty HTTP response");

    stage = "http_parse";
    const response = parseHTTPResponse(raw);
    statusCode = response.statusCode;
    if (statusCode !== 200) {
      const bodyPreview = response.body ? ` body: ${response.body.slice(0, 120)}` : "";
      return result(false, `unexpected HTTP status: ${statusCode}${bodyPreview}`);
    }

    let payload;
    try {
      payload = JSON.parse(response.body);
    } catch (error) {
      return result(false, `invalid JSON response: ${String(error?.message || error)}`);
    }
    const exitIP = getExitIP(payload);
    if (!exitIP) return result(false, "probe JSON missing a valid exit IP");

    stage = "complete";
    return result(true, null, payload);
  } catch (error) {
    const elapsed = Math.round(performance.now() - stageStartedAt);
    if (stage === "tcp_connect" && connectMs === null) connectMs = elapsed;
    if (stage === "tls_handshake" && tlsMs === null) tlsMs = elapsed;
    if ((stage === "http_write" || stage === "http_read") && httpMs === null) httpMs = elapsed;
    return result(false, String(error?.message || error));
  } finally {
    try {
      if (tlsClient) tlsClient.close();
      else socket?.close();
    } catch { }
  }
}

async function probeCandidate(rawCandidate, env, colo) {
  const candidate = parseCandidate(rawCandidate);
  const timeoutMs = parsePositiveInt(env.PROBE_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, 20000);
  const readLimit = parsePositiveInt(env.PROBE_READ_LIMIT, DEFAULT_READ_LIMIT, 256 * 1024);
  const [ipv4, ipv6] = await Promise.all(
    PROBE_TARGETS.map(target => probeTarget(candidate, target, timeoutMs, readLimit)),
  );

  const supportsIPv4 = ipv4.ok && getIPFamily(getExitIP(ipv4.exit)) === "ipv4";
  const supportsIPv6 = ipv6.ok && getIPFamily(getExitIP(ipv6.exit)) === "ipv6";
  const inferredStack = supportsIPv4 && supportsIPv6
    ? "dual_stack"
    : supportsIPv4 ? "ipv4_only" : supportsIPv6 ? "ipv6_only" : "unknown";
  // responseTime represents mean TCP setup time for successful family probes.
  // Failed-family timeouts must not inflate the displayed latency of a usable relay.
  const connectTimes = [ipv4, ipv6]
    .filter(probe => probe.ok && Number.isFinite(probe.connect_ms))
    .map(probe => probe.connect_ms);
  const responseTime = connectTimes.length
    ? Math.ceil(connectTimes.reduce((sum, value) => sum + value, 0) / connectTimes.length)
    : 0;

  // Keep both family failures in probe_results; the Go client groups these by
  // stage (TCP / TLS / HTTP) instead of collapsing every failure to "invalid".
  const probeErrors = [ipv4.error, ipv6.error].filter(Boolean);
  const runtimeError = supportsIPv4 || supportsIPv6 ? "" : (
    probeErrors.find(error =>
      /not implemented|not available|is not a function|unsupported .*option|module .*not found|connect\(\) is not available|proxy request failed|cannot connect to the specified address|trying to connect to a HTTP-based/i.test(error),
    ) || ""
  );

  return {
    candidate: rawCandidate,
    success: ipv4.ok || ipv6.ok,
    proxyIP: candidate.host,
    portRemote: candidate.port,
    inferred_stack: inferredStack,
    supports_ipv4: supportsIPv4,
    supports_ipv6: supportsIPv6,
    dual_stack: supportsIPv4 && supportsIPv6,
    responseTime,
    colo: colo || "CF",
    timeStamp: new Date().toISOString(),
    probe_results: { ipv4, ipv6 },
    runtime_error: runtimeError,
    message: probeErrors.join("; "),
  };
}

function parsePositiveInt(value, fallback, max = Number.MAX_SAFE_INTEGER) {
  const parsed = Number.parseInt(String(value ?? ""), 10);
  return Number.isInteger(parsed) && parsed > 0 ? Math.min(parsed, max) : fallback;
}

async function mapWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let nextIndex = 0;
  async function run() {
    while (true) {
      const index = nextIndex++;
      if (index >= items.length) return;
      results[index] = await worker(items[index], index);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run));
  return results;
}

function getCheckInputs(request, body, url) {
  const source = request.method === "GET"
    ? (url.searchParams.get("proxyips") || url.searchParams.get("proxyip") || "")
    : (body.proxyips ?? body.proxyip ?? "");
  const values = Array.isArray(source) ? source : String(source).split(/[\s,]+/);
  return uniqueStrings(values.map(value => String(value || "").trim()).filter(Boolean));
}

function getResolveInputs(body) {
  const values = Array.isArray(body.targets)
    ? body.targets
    : Array.isArray(body.proxyips) ? body.proxyips : [];
  return uniqueStrings(values.map(value => String(value || "").trim()).filter(Boolean));
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const route = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "OPTIONS") {
      if (["/", "/health", "/check", "/resolve", "/resolve-batch"].includes(route)) {
        return new Response(null, { status: 204, headers: CORS_HEADERS });
      }
      return json({ ok: false, error: "not found" }, 404);
    }

    if (route === "/" || route === "/health") {
      return json({
        ok: true,
        service: "CloudflareBestIP ProxyIP API",
        provider: "cloudflarebestip",
        api_version: 4,
        capabilities: ["tcp", "tls", "sni", "http", "ipv4", "ipv6", "dns", "txt", "probe_diagnostics", "certificate_san_cn", "public_exit_ip"],
        tls_transport: "cloudflare:sockets + TLSClientMini (CMLiu-compatible)",
        probe_concurrency: CHECK_CONCURRENCY,
        check_batch_limit: CHECK_BATCH_LIMIT,
        endpoints: ["/resolve", "/resolve-batch", "/check"],
      });
    }

    if (!["/check", "/resolve", "/resolve-batch"].includes(route)) {
      return json({ ok: false, error: "not found" }, 404);
    }

    if (route === "/check" && !["GET", "POST"].includes(request.method)) {
      return json({ ok: false, error: "method not allowed" }, 405, { Allow: "GET, POST, OPTIONS" });
    }
    if (route === "/resolve" && request.method !== "GET") {
      return json({ ok: false, error: "method not allowed" }, 405, { Allow: "GET, OPTIONS" });
    }
    if (route === "/resolve-batch" && request.method !== "POST") {
      return json({ ok: false, error: "method not allowed" }, 405, { Allow: "POST, OPTIONS" });
    }

    if (env.API_TOKEN && readToken(request, url) !== env.API_TOKEN) {
      return json({ ok: false, error: "unauthorized" }, 401, { "WWW-Authenticate": "Bearer" });
    }

    if (route === "/check") {
      let body = {};
      if (request.method === "POST") {
        const parsed = await readBoundedJSON(request);
        if (parsed.error) return json({ ok: false, error: parsed.error }, 400);
        body = parsed.body;
      }

      const candidates = getCheckInputs(request, body, url);
      if (!candidates.length) return json({ ok: false, error: "missing proxyip" }, 400);
      if (candidates.length > CHECK_BATCH_LIMIT) {
        return json({ ok: false, error: `check batch limit is ${CHECK_BATCH_LIMIT}` }, 413);
      }
      if (candidates.some(value => !isGloballyRoutableCandidate(value))) {
        return json({ ok: false, error: "all candidates must be globally routable IPv4:PORT or [IPv6]:PORT addresses" }, 400);
      }

      try {
        const results = await mapWithConcurrency(
          candidates,
          CHECK_CONCURRENCY,
          candidate => probeCandidate(candidate, env, request.cf?.colo),
        );
        return json(results.length === 1 ? results[0] : results);
      } catch (error) {
        return json({ ok: false, error: String(error?.message || error) }, 502);
      }
    }

    if (route === "/resolve") {
      const input = url.searchParams.get("proxyip") || "";
      if (!input.trim()) return json({ ok: false, error: "missing proxyip" }, 400);
      try {
        return json(await resolveTarget(input));
      } catch (error) {
        return json({ ok: false, error: String(error?.message || error) }, 400);
      }
    }

    const parsed = await readBoundedJSON(request);
    if (parsed.error) return json({ ok: false, error: parsed.error }, 400);
    const inputs = getResolveInputs(parsed.body);
    if (!inputs.length) return json({ ok: false, error: "targets must be a non-empty array" }, 400);
    if (inputs.length > RESOLVE_BATCH_LIMIT) {
      return json({ ok: false, error: `resolve batch limit is ${RESOLVE_BATCH_LIMIT}` }, 413);
    }

    const results = await Promise.all(inputs.map(async input => {
      try {
        return { input, targets: await resolveTarget(input) };
      } catch (error) {
        return { input, targets: [], error: String(error?.message || error) };
      }
    }));
    return json({ results });
  },
};

