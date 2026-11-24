# Third-party notices

## CMLiu / CF-Workers-CheckProxyIP

- Repository: https://github.com/cmliu/CF-Workers-CheckProxyIP
- Upstream file used by the deployment scripts: `_worker.js`
- License status: the upstream `LICENSE` file and GitHub repository metadata identify GPL-3.0, while the current README project-tree section still says MIT. These upstream declarations conflict. This package records the license in the actual `LICENSE` file (GPL-3.0) but does not claim the contradiction is authoritatively resolved; obtain confirmation from the upstream maintainer before independently redistributing the downloaded `_worker.js`.
- The deployment scripts download the selected upstream revision as `_worker.upstream.js`; this source is not rewritten by CloudflareBestIP. Preserve the upstream copyright and license notices when distributing a deployed or bundled copy.

## ToiCF / CF-Workers-CheckProxyIP

- Repository: https://github.com/ToiCF/CF-Workers-CheckProxyIP
- License: GPL-3.0 (see the upstream repository's `LICENSE` file)
- CloudflareBestIP currently implements a protocol adapter for its `/probe` API. The ToiCF Worker source itself is not copied into this deployment package.

## CloudflareBestIP API gateway

`worker-api.js` is maintained in this repository and is covered by the repository root license. It is an API gateway around the CMLiu upstream probe implementation, not a replacement implementation of the upstream TCP/TLS probe engine.
