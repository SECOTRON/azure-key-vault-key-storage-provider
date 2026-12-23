# Changelog

## [0.3.0](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/compare/v0.2.1...v0.3.0) (2026-12-23)


### Features

* **cli/configure:** --migrate brings an older config.json to the current form ([9af17b9](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/9af17b90aa80ef18ac72727805bf102173e9ab0f))
* **cli/configure:** configure command writes config.json after live Key Vault checks ([8af658a](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/8af658ab137327793b855300504aa5075a073a62))
* **cli/configure:** unattended setup from Azure VM user data, an answers file or MSI properties ([365ac4e](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/365ac4e4ec0dd6fc40acdca472949d48c9425fbc))

## [0.2.1](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/compare/v0.2.0...v0.2.1) (2026-12-23)


### Bug Fixes

* **ksp/config:** reject duplicate create processes, warn on unknown settings ([f537efa](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/f537efa42fe76b20ba7dbb5fbbdafb7bc1a96b22))
* **ksp/created:** case-insensitive in-memory store, testable registry store ([54fc790](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/54fc790ac0198a04c4bc1c7b4bf056c71921ed81))
* **ksp/create:** reuse only keys with the requested key_ops; report half-done deletes ([e03ba1f](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/e03ba1ff5025b4edd7435453d1258ea3d8877da8))

## [0.2.0](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/compare/v0.1.1...v0.2.0) (2026-12-22)


### Features

* **ksp/create:** create keys in Key Vault for processes listed under create ([dddf09f](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/dddf09fbb6569aef54aa5af78dbed06c7303f4be))
* **ksp/create:** delete created keys in Key Vault, "*" for any process ([d3cb0e3](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/d3cb0e323f1ade82596614e42a7026831d9bf6fc))
* **ksp/create:** explain a refused setting on a key being created (event 210) ([6050fb7](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/6050fb7ad0f3fc6996045f1ae89f10bf1f470899))
* **ksp/decrypt:** RSA decryption through Key Vault, local encryption ([b8a9414](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/b8a94142e3f1b8105a8c5acc123dbf3e4793b3dc))


### Bug Fixes

* **ksp/create:** a refused Key Vault delete fails NCryptDeleteKey, changes nothing ([6996000](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/69960009277ceaf6509feb164a6fc020a21b0597))

## [0.1.1](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/compare/v0.1.0...v0.1.1) (2026-12-18)


### Documentation

* raise the quota note to 20 vCPUs, add an app-control hash fallback, drop .wixpdb from releases ([19df068](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/19df068bdb0eef03ee18fdd532273746e5ab254b))
* releases are Authenticode-signed by SECOTRON from v0.1.1 ([4346046](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/4346046f45d7228ce1dd6896c064a7b38c55a0ed))

## 0.1.0 (2026-12-18)


### Features

* **keyvault/arc:** managed identity on Azure Arc-enabled servers ([200c41c](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/200c41c30809ddb660bc85f5ba3315683f03419a))
* **provider:** adopt pre-provisioned keys for CA renewal with a new key ([375ccdf](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/375ccdf80419a65006780c740872abd2bcd897f5))
* SECOTRON Azure Key Vault KSP ([93437d7](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/93437d7c1ca3dab70fc8dbde375398a748ef17ac))


### Bug Fixes

* **build:** link the C runtime statically in MSVC builds ([0d8035a](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/0d8035af49a581005e8663bed8df82c7fff1561e))
* **ci:** harden VM test, release and repository security settings ([1c61848](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/1c618488d8186114264d171b1d3463ea97bf3f16))
* **ci:** make the first CI run green ([e715420](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/e715420448f16191f4e39d70a04a5153029b5754))
* **ci:** reuse persistent HSM test keys instead of creating them per run ([d2f786b](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/d2f786bc936fd2ccd2a693b6a01f90821a1e1b41))
* **ci:** set the CA VM's DNS server on every interface the DNS client knows ([e668a93](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/e668a9353ef4aeeab0b9659cdad9a34494ac65d8))
* **ci:** use GitHub immutable OIDC subject for Azure login ([ba7dbee](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/ba7dbee353970450b762379aa7c4835b1a134ec9))
* **deps:** update windows-sys to 0.101, thiserror to 2 and sha2 to 0.11 ([fb9a5aa](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/fb9a5aa2b4e2525a3ce30c1b1f4a5550956f46ac))
* **ksp/entra:** drop the SHA-1 certificate thumbprint from client assertions ([2b70464](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/2b70464c4433b726e3257ae45af454b293724f62))
* **ksp/security:** harden key access, configuration, secrets and Key Vault calls ([812ed94](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/812ed94a463706ae6d9d31ad13a62175e099eb4a))
* **packaging/msi:** lock the config folder and run custom actions quietly ([1f8985c](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/1f8985cb1125bb8d178a540d2b4fb2f0b633e80a))


### Documentation

* **contributing:** describe the enterprise CA and soak tests ([3c9a32b](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/3c9a32b755c8d53895ef27f71b54ead2bcb6d311))
* **renewal:** document CA certificate renewal with the same or a new key ([bd863dd](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/bd863dd23e7aa73c6df3d70d2196b18d107af39c))
* **security:** document the hardened security model and setup ([dffe2d7](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/dffe2d7ffabedcfa2f11226e621fcde98d704800))
* **support:** Windows Server 2019, 2022 and 2025 (Desktop and Core) pass the VM matrix ([3203120](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/320312043e5e5ca22e11ce323f7813b0fb840f65))
* **testers-wanted:** list what is implemented but not validated, and ask for test reports ([c00b6ec](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/c00b6ecff1869e3e056ded40ea510b0400606516))
* **troubleshooting:** list key role assignments with an explicit projection ([1dee757](https://github.com/SECOTRON/azure-key-vault-key-storage-provider/commit/1dee757fd7ba77a0d894e33cb725adb515e91828))
