# Third-party notices

## ToiCF / CF-Workers-CheckProxyIP

`tls-client.js` includes the TLSClientMini implementation from `Check_Proxy.js` in:
<https://github.com/ToiCF/CF-Workers-CheckProxyIP>

The upstream repository's `LICENSE` declares GPL-3.0. The implementation is redistributed under those terms; the full license text is included as `GPL-3.0.txt`. CloudflareBestIP's modifications are dated in the source header.

## CMLiu / CF-Workers-CheckProxyIP

The certificate SAN/CN hostname-matching logic and `/check` probe flow are adapted from:
<https://github.com/cmliu/CF-Workers-CheckProxyIP>

The repository's current `LICENSE` file also declares GPL-3.0 (the README's License paragraph says MIT, but the checked-in LICENSE file is authoritative). The adapted Worker and bundled copy-source file are marked GPL-3.0-only; the license text is included as `GPL-3.0.txt`.
