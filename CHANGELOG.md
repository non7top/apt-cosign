# Changelog

## [0.9.2](https://github.com/non7top/apt-cosign/compare/v0.9.1...v0.9.2) (2026-12-25)


### Bug Fixes

* **deps:** bump github.com/sigstore/sigstore-go ([42fc7fe](https://github.com/non7top/apt-cosign/commit/42fc7fe2f5c41bc3fdc6d2c94e4dc2bfa9fe4aca))
* **deps:** bump github.com/sigstore/sigstore-go from 1.4.1 to 1.4.2 in the go group ([0562518](https://github.com/non7top/apt-cosign/commit/0562518cab1f0c0f9d0088e4d20c4c090169abae))

## [0.9.1](https://github.com/non7top/apt-cosign/compare/v0.9.0...v0.9.1) (2026-12-16)


### Bug Fixes

* close/cleanup gaps in FetchToFile, OIDC token request, InRelease architectures, Sources docs ([2d9d939](https://github.com/non7top/apt-cosign/commit/2d9d939ba67a65c08e86942243a95a5de10b872d))
* **deps:** bump golang.org/x/sys from 0.50.0 to 0.51.0 in the go group ([6967619](https://github.com/non7top/apt-cosign/commit/69676192d8b13ea43c1b14778bc6d5c1bac90ce5))
* **deps:** bump golang.org/x/sys from 0.50.0 to 0.51.0 in the go group ([49b9e10](https://github.com/non7top/apt-cosign/commit/49b9e10468a13ebcdbacc4cb929c82527ec8a46f))
* **fetch:** report close errors and remove the partial file when a download fails ([0da26f1](https://github.com/non7top/apt-cosign/commit/0da26f173c2801cea151ccedf16c487175f0a963))
* **fetch:** require https, restrict owner/repo derivation to repo hosts, keep query strings in bundle URLs ([007e479](https://github.com/non7top/apt-cosign/commit/007e479e390049b58dacdf8630ce5760c6f70a0f))
* **method:** open file-backed debug log after dropping privileges ([eac1727](https://github.com/non7top/apt-cosign/commit/eac1727937dc66121f09067d4e6f651a5da623ae))
* **privs:** chown the cache dir race-free and recursively before dropping privileges ([fc2265c](https://github.com/non7top/apt-cosign/commit/fc2265c08e4263f79e2cf776d76a02e0e4869cd1))
* **privs:** set no_new_privs on all threads, check root gid and saved ids, fail closed off Linux ([dd36d0d](https://github.com/non7top/apt-cosign/commit/dd36d0d195fe6b517f74d67e406aa89f876e976d))
* **repo:** derive InRelease Architectures from the staged Packages index ([4e5180b](https://github.com/non7top/apt-cosign/commit/4e5180bcb9472870673bb40ffdcd3737264d3582))
* **sign:** time out and bound the Actions OIDC token request, reject an empty token ([d4d77c4](https://github.com/non7top/apt-cosign/commit/d4d77c48d91bb2594bf7f69b37fa952662199522))

## [0.9.0](https://github.com/non7top/apt-cosign/compare/v0.8.2...v0.9.0) (2026-12-08)


### Features

* **fetch:** support GitHub Pages URLs for zero-config owner/repo derivation ([76ac6e1](https://github.com/non7top/apt-cosign/commit/76ac6e14031f6a124cc7bae36dde0f1bb0669daa))
* **fetch:** support GitHub Pages URLs for zero-config owner/repo derivation ([ad70069](https://github.com/non7top/apt-cosign/commit/ad700693a4db7d5340fe6fefb552dfd763717e8f))


### Bug Fixes

* **aptmsg:** sanitize IPC headers and reject truncated messages ([b75b43b](https://github.com/non7top/apt-cosign/commit/b75b43b3144db8b1668ac7a46ac3dcb71971db3e))
* **config:** dispatch sources by longest match prefix instead of name ([e4147fb](https://github.com/non7top/apt-cosign/commit/e4147fb0b6baf6d895c3d65322d48d7262bc078c))
* **config:** enforce path and host boundaries in source match prefix evaluation ([ff7e79b](https://github.com/non7top/apt-cosign/commit/ff7e79bb467d4d6e2a94734ce38a1f0766149a5b))
* **config:** fail closed on partial Fields, non-positive rekorLogIndex, and RekorServer ([9756cce](https://github.com/non7top/apt-cosign/commit/9756cce15e4593d8233496bbb5f2b504cc62a3eb))
* **deps:** bump the go group across 1 directory with 2 updates ([e21026c](https://github.com/non7top/apt-cosign/commit/e21026cad445e30e4d9019010f69309fb67c47fc))
* **deps:** bump the go group across 1 directory with 2 updates ([3257aae](https://github.com/non7top/apt-cosign/commit/3257aae26f107247655830d721f2215e26321398))
* **fetch:** synchronize bundle resolution with followed redirect locations ([0eb7e34](https://github.com/non7top/apt-cosign/commit/0eb7e34aa3e6f99a5f80d0915146987035dded3c))
* **fetch:** synchronize bundle resolution with followed redirect locations ([a91c6bc](https://github.com/non7top/apt-cosign/commit/a91c6bc768c30524bef9134a5fa4fbaeb5b88576))
* **method:** add DropPrivsOrDie with exit 112 and Debug::NoDropPrivs, matching apt ([82e9a3d](https://github.com/non7top/apt-cosign/commit/82e9a3d2a6d08690079e5ee8caa87f633cf9af35))
* **method:** address review feedback on debug logging ([1469be3](https://github.com/non7top/apt-cosign/commit/1469be391d25c6e566a626fc04e76820d15dc9e5))
* **method:** disable debug log by default and enforce safe open flags ([7424c42](https://github.com/non7top/apt-cosign/commit/7424c429832e07c98b590831bc91931f40d30d5f))
* **method:** drop root privileges to apt sandbox user after configuration ([9456b66](https://github.com/non7top/apt-cosign/commit/9456b66d8594d2972e652ae220ee79a25e837c6f))
* **method:** drop root privileges to apt sandbox user after configuration ([a7862b7](https://github.com/non7top/apt-cosign/commit/a7862b7bb2cbce5c15ed3520ac4987b37fa37acf))
* **method:** land privilege-drop parity with apt and stderr fallback test ([f79444c](https://github.com/non7top/apt-cosign/commit/f79444cb12ec4e62e4ebd85a81393e5fbc9afaf2))
* **method:** send Transient-Failure on temporary network and server errors ([4e62aea](https://github.com/non7top/apt-cosign/commit/4e62aea44b89b1323a5af7af1f97ece6aacdcc33))
* **method:** send Transient-Failure on temporary network and server errors ([0e1b691](https://github.com/non7top/apt-cosign/commit/0e1b691d6186e2b3d68b4320e36cda901a5506ad))
* **method:** stream artifact from disk during bundle verification ([6c5a4f3](https://github.com/non7top/apt-cosign/commit/6c5a4f39c8968dd5da777b9deffb6e9e1d627210))
* **method:** stream artifact from disk during bundle verification ([7b231b1](https://github.com/non7top/apt-cosign/commit/7b231b1ec7426c5ab0d1a0038c874ad08925b1bb))
* **security:** harden APT IPC framing, policy validation, and TUF cache fallback ([327037d](https://github.com/non7top/apt-cosign/commit/327037d9a003543085181671dbe614c95b54d083))
* **verify:** address review feedback on TUF retry and cache fallback ([fc0f174](https://github.com/non7top/apt-cosign/commit/fc0f174064e7ecf5edf2c01e34b8587caa042926))
* **verify:** bound TUF ForceCache fallback age and log 101 warning ([07e2809](https://github.com/non7top/apt-cosign/commit/07e28098d022d5133c90b49db1b0726788425764))
* **verify:** retry trusted root refresh and fallback to cached root on CDN failure ([eda94fe](https://github.com/non7top/apt-cosign/commit/eda94fed151379a9bdaeb331cfd539dfb280fb5b))

## [0.8.2](https://github.com/non7top/apt-cosign/compare/v0.8.1...v0.8.2) (2026-11-02)


### Bug Fixes

* **deps:** bump the go group across 1 directory with 3 updates ([32e9cf4](https://github.com/non7top/apt-cosign/commit/32e9cf4eb6e7dd15bf5574f904808e60a026a50c))
* **deps:** bump the go group across 1 directory with 3 updates ([385b84e](https://github.com/non7top/apt-cosign/commit/385b84edda96512f6986b57464cd5dd243dc1cdf))

## [0.8.1](https://github.com/non7top/apt-cosign/compare/v0.8.0...v0.8.1) (2026-11-02)


### Bug Fixes

* **method:** send 200 URI Start so apt's Get: line and Fetched-size accounting work ([11393a3](https://github.com/non7top/apt-cosign/commit/11393a3f9323b88c3ff7eec97e9720d5824d54e1))
* **method:** send 200 URI Start so apt's Get: line and Fetched-size accounting work ([674d4d0](https://github.com/non7top/apt-cosign/commit/674d4d018d332a17b7e52a72bac054d7e2aa5b80))
* publish and sign Packages.xz next to Packages.gz ([b90bf20](https://github.com/non7top/apt-cosign/commit/b90bf20a01c44a4b940e31ae4cb08c4be1c65eed))
* publish and sign Packages.xz next to Packages.gz ([ac1db64](https://github.com/non7top/apt-cosign/commit/ac1db6467bcc83aba06fdbe3aeae3688d1d42968))

## [0.8.0](https://github.com/non7top/apt-cosign/compare/v0.7.0...v0.8.0) (2026-09-07)


### Features

* add README and CI-built release workflow ([51b60fb](https://github.com/non7top/apt-cosign/commit/51b60fbc97345a08ee609aff1db8cd0585c466e4))
* adopt release-please for versioning and releases ([9a0d186](https://github.com/non7top/apt-cosign/commit/9a0d1865df77701a056b42ccba13d9b179b9e47e))
* **ci:** extract apt-repo publish/sign into reusable composite actions ([f36ddb0](https://github.com/non7top/apt-cosign/commit/f36ddb0f928700f48e79544942ed5fcbfa5ec3aa))
* **ci:** extract apt-repo publish/sign into reusable composite actions ([5a9f9d3](https://github.com/non7top/apt-cosign/commit/5a9f9d39fba0f2ef6f5280e07afd594e4f97e2fb))
* derive owner/repo for zero-config GitHub-hosted sources ([2d19395](https://github.com/non7top/apt-cosign/commit/2d193956ef96788d25c6f79941dff835ab6ec638))
* derive owner/repo for zero-config GitHub-hosted sources ([7201447](https://github.com/non7top/apt-cosign/commit/72014476c9feeb8c455b521ef99ff885b5471c7a))
* host apt-cosign as a real raw.githubusercontent.com apt repo ([0d749ee](https://github.com/non7top/apt-cosign/commit/0d749ee8747b7b62964c29545b733192fdbabbe8))
* host apt-cosign as a real raw.githubusercontent.com apt repo ([bd1250e](https://github.com/non7top/apt-cosign/commit/bd1250e1bbbcef0c4829d1743f28e7e2bedd45aa))
* per-source identity policy, derived owner/repo, self-update default ([b07c028](https://github.com/non7top/apt-cosign/commit/b07c028ed55a97dc07257c76d39dae9818493b55))
* per-source identity policy, derived owner/repo, self-update default ([1becdf3](https://github.com/non7top/apt-cosign/commit/1becdf33767112d7c62d020dfe6787333aa2d4a0))
* stage and sign a Packages.gz alongside the plain Packages index ([26ea250](https://github.com/non7top/apt-cosign/commit/26ea25099c6788055c2dc0c514de9935d321ac37))
* stage and sign a Packages.gz alongside the plain Packages index ([54d56ef](https://github.com/non7top/apt-cosign/commit/54d56ef4f0a19c21b238e013991f9beac73ddbc5)), closes [#21](https://github.com/non7top/apt-cosign/issues/21)


### Bug Fixes

* **debian:** stop shipping the example policy where apt silently ignores it ([d71fcca](https://github.com/non7top/apt-cosign/commit/d71fcca31b8a103c188a89cdb830bc69520462fd))
* **debian:** stop shipping the example policy where apt silently ignores it ([9253ffd](https://github.com/non7top/apt-cosign/commit/9253ffdde7038d4661eca15f591328c67afa2c30))
* drop the shipped self-update default policy ([ebff25b](https://github.com/non7top/apt-cosign/commit/ebff25b5733e0c0ba7024dd49d978387bf7e0563))

## [0.7.0](https://github.com/non7top/apt-cosign/compare/v0.6.0...v0.7.0) (2026-09-07)


### Features

* stage and sign a Packages.gz alongside the plain Packages index ([e823892](https://github.com/non7top/apt-cosign/commit/e82389271a35544d102022b360f8556218fb431d))
* stage and sign a Packages.gz alongside the plain Packages index ([b503c79](https://github.com/non7top/apt-cosign/commit/b503c7967c81cf8fe425bfba8e0ef425af00d5b3)), closes [#21](https://github.com/non7top/apt-cosign/issues/21)


### Bug Fixes

* **debian:** stop shipping the example policy where apt silently ignores it ([6dc78d7](https://github.com/non7top/apt-cosign/commit/6dc78d7343d149fa15fcd2d617c0f48fe3c9ab7f))
* **debian:** stop shipping the example policy where apt silently ignores it ([4f71a66](https://github.com/non7top/apt-cosign/commit/4f71a666da1db374a6f7e370388ca7c0e14b31bb))

## [0.6.0](https://github.com/non7top/apt-cosign/compare/v0.5.0...v0.6.0) (2026-09-06)


### Features

* **ci:** extract apt-repo publish/sign into reusable composite actions ([637564c](https://github.com/non7top/apt-cosign/commit/637564cade48dd116775fc1a98e68b669f76d9cc))
* **ci:** extract apt-repo publish/sign into reusable composite actions ([380196e](https://github.com/non7top/apt-cosign/commit/380196e2f09ea83e933112e0ae21888301e0ec2f))

## [0.5.0](https://github.com/non7top/apt-cosign/compare/v0.4.0...v0.5.0) (2026-09-06)


### Features

* derive owner/repo for zero-config GitHub-hosted sources ([671528c](https://github.com/non7top/apt-cosign/commit/671528c9a764fef4830faccf1000a288e10901d5))
* derive owner/repo for zero-config GitHub-hosted sources ([d2a6cc1](https://github.com/non7top/apt-cosign/commit/d2a6cc1cf38844c6d6a4342e40d64ebd517293f4))

## [0.4.0](https://github.com/non7top/apt-cosign/compare/v0.3.0...v0.4.0) (2026-09-06)


### Features

* per-source identity policy, derived owner/repo, self-update default ([b80b24d](https://github.com/non7top/apt-cosign/commit/b80b24d33d9cd44a893e8ebed2e79c01853ce344))
* per-source identity policy, derived owner/repo, self-update default ([f193cff](https://github.com/non7top/apt-cosign/commit/f193cffc0d43ea2d59cbc8017227f7d7091fe0cb))


### Bug Fixes

* drop the shipped self-update default policy ([a5fafe5](https://github.com/non7top/apt-cosign/commit/a5fafe5986d6d915ee226e2a87f1b1a3ddd08ead))

## [0.3.0](https://github.com/non7top/apt-cosign/compare/v0.2.0...v0.3.0) (2026-09-06)


### Features

* host apt-cosign as a real raw.githubusercontent.com apt repo ([2c7bfce](https://github.com/non7top/apt-cosign/commit/2c7bfce38b2a178da75777431a0615ff1db56ad8))
* host apt-cosign as a real raw.githubusercontent.com apt repo ([6171a18](https://github.com/non7top/apt-cosign/commit/6171a18473172c7537111fd7a9512246664acbcd))

## [0.2.0](https://github.com/non7top/apt-cosign/compare/v0.1.0...v0.2.0) (2026-09-06)


### Features

* add README and CI-built release workflow ([b9f89a7](https://github.com/non7top/apt-cosign/commit/b9f89a73b67305901f5128c981a840e813174c1e))
* adopt release-please for versioning and releases ([915b432](https://github.com/non7top/apt-cosign/commit/915b432904f623412804dcfe58a2e92f3401520c))
