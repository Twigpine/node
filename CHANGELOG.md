# Changelog

## [0.10.2](https://github.com/Twigpine/node/compare/v0.10.1...v0.10.2) (2027-01-02)


### Bug Fixes

* **cli:** sign status, tree and ref reads, and bound the pins error body ([#930](https://github.com/Twigpine/node/issues/930)) ([918cce4](https://github.com/Twigpine/node/commit/918cce442fdea54886619328aa7535256407d146))
* **node:** accept SHA-256 commit ids in the status API ([#973](https://github.com/Twigpine/node/issues/973)) ([3add37d](https://github.com/Twigpine/node/commit/3add37d25fbec2f8612f6f517bc43bc102fbdca5))
* **node:** announce every push that recovery proves landed ([#975](https://github.com/Twigpine/node/issues/975)) ([8c5542f](https://github.com/Twigpine/node/commit/8c5542fbc908c574ab6b4b2ea1bd19ad9b5de3e2))
* **node:** ask the chain RPC which chain it serves ([#969](https://github.com/Twigpine/node/issues/969)) ([54e47be](https://github.com/Twigpine/node/commit/54e47be6f28d3e9719837886c3e19d7e471d15a1))
* **node:** bound the author check in close_issue ([#933](https://github.com/Twigpine/node/issues/933)) ([201bc99](https://github.com/Twigpine/node/commit/201bc99c605fe8e739b4564368d989d3ab5f55e3))
* **node:** build a filtered fetch from one reading of the refs ([#949](https://github.com/Twigpine/node/issues/949)) ([4d5f842](https://github.com/Twigpine/node/commit/4d5f84274de0b85be3016153faf2c0471e533fea))
* **node:** deduplicate HTTP ref-update notifications ([#941](https://github.com/Twigpine/node/issues/941)) ([a733e03](https://github.com/Twigpine/node/commit/a733e03b1514a7b679d441c948487e5cf5ab733c))
* **node:** do not reject model releases over storage trouble ([#935](https://github.com/Twigpine/node/issues/935)) ([dc988a7](https://github.com/Twigpine/node/commit/dc988a78b615e70bb048bb97e6a0301988b8fc0b))
* **node:** do not serve or certify a push the node died uploading ([#974](https://github.com/Twigpine/node/issues/974)) ([4c2f788](https://github.com/Twigpine/node/commit/4c2f78809429f53f3639f63d59ca805f707da4fa))
* **node:** find an object by its CID when Pinata returned that same CID ([#956](https://github.com/Twigpine/node/issues/956)) ([81594a6](https://github.com/Twigpine/node/commit/81594a615601f9f96d07e7efbcc2b4aa6d91f097))
* **node:** finish an unresolved fork on retry instead of deleting it ([#945](https://github.com/Twigpine/node/issues/945)) ([eea1f05](https://github.com/Twigpine/node/commit/eea1f052ccc06737806cfe25e5dcab5060d3561a))
* **node:** free a purged repo's pin-source slots ([#972](https://github.com/Twigpine/node/issues/972)) ([8882848](https://github.com/Twigpine/node/commit/88828482837d96f826e6928fe7d35685cf695246))
* **node:** give push notifications their own name lookup slots ([#959](https://github.com/Twigpine/node/issues/959)) ([1def990](https://github.com/Twigpine/node/commit/1def990170a05e1f71288380bfdaf8a36dcb24b9))
* **node:** keep a bounty's escrow transaction hash ([#966](https://github.com/Twigpine/node/issues/966)) ([c078c7e](https://github.com/Twigpine/node/commit/c078c7eee77a99bf707a110ef14478644eb06e19))
* **node:** keep comments posted by a short issue id ([#955](https://github.com/Twigpine/node/issues/955)) ([d768847](https://github.com/Twigpine/node/commit/d7688475e33bd045c8ced69119c76f657430eadb))
* **node:** keep DHT DID records monotonic across expiry ([#940](https://github.com/Twigpine/node/issues/940)) ([f7620d0](https://github.com/Twigpine/node/commit/f7620d0ba5c7de1edb7ee2d24af52e731244b1ba))
* **node:** label updates that arrived over HTTP in the event feed ([#977](https://github.com/Twigpine/node/issues/977)) ([c80bced](https://github.com/Twigpine/node/commit/c80bced668852dd458cb9a96715c06d4e21137a8))
* **node:** let a reader named by bare key read the repo ([#952](https://github.com/Twigpine/node/issues/952)) ([ad92cbb](https://github.com/Twigpine/node/commit/ad92cbb508ee0465c7b4a155553235838570d6c3))
* **node:** let a repo with hidden paths be mirrored once it has an issue ([#968](https://github.com/Twigpine/node/issues/968)) ([199ccab](https://github.com/Twigpine/node/commit/199ccab816d8aa6f4098e25d4a07112e00920c85))
* **node:** list a repo's bounties for either spelling of its owner ([#954](https://github.com/Twigpine/node/issues/954)) ([402e62a](https://github.com/Twigpine/node/commit/402e62acb89c716c8191ef7b55ae84bc9a99164e))
* **node:** make git HEAD follow the repo's default branch ([#950](https://github.com/Twigpine/node/issues/950)) ([fc989c9](https://github.com/Twigpine/node/commit/fc989c9287bffdd5bce6d6b6050e4eac81deee62))
* **node:** match the refUpdates subscription filter in either owner spelling ([#958](https://github.com/Twigpine/node/issues/958)) ([745efc4](https://github.com/Twigpine/node/commit/745efc4d5ac62249bb6a046167d10a9867c4b8e5))
* **node:** recheck push authorization after acquiring write lock ([#942](https://github.com/Twigpine/node/issues/942)) ([fc0129b](https://github.com/Twigpine/node/commit/fc0129ba536bbe417679eedc6a928d48ebca434f))
* **node:** record a mirror's real default branch ([#957](https://github.com/Twigpine/node/issues/957)) ([7d9ea84](https://github.com/Twigpine/node/commit/7d9ea846f35a40e57660c5f69a9cc9a86fd0c8a4))
* **node:** refuse a fork whose source changed visibility while it was copied ([#948](https://github.com/Twigpine/node/issues/948)) ([8e1d3da](https://github.com/Twigpine/node/commit/8e1d3da3f8f7dc4be0d06d532ab3efab2aed855e))
* **node:** report peer lookup errors, count label characters, warn on a bad close limit ([#931](https://github.com/Twigpine/node/issues/931)) ([9d1f570](https://github.com/Twigpine/node/commit/9d1f5707c40b9a7520951b2fa4b7aee63564e5ff))
* **node:** send nothing to a webhook whose event list is unreadable ([#964](https://github.com/Twigpine/node/issues/964)) ([56f640a](https://github.com/Twigpine/node/commit/56f640aaca55025289d9974981e8b5a0417329bf))
* **node:** stop an unanswering peer from stalling push notifications ([#928](https://github.com/Twigpine/node/issues/928)) ([40d2f5e](https://github.com/Twigpine/node/commit/40d2f5e0683f64b2594f233c808faaa943adff0e))
* **node:** stop publishing the chain RPC URL ([#970](https://github.com/Twigpine/node/issues/970)) ([35caad9](https://github.com/Twigpine/node/commit/35caad9ef4030b9250346e46db05d303c1fa0e27))
* **node:** stop unsigned gossip events from queueing a sync ([#943](https://github.com/Twigpine/node/issues/943)) ([cd1fb08](https://github.com/Twigpine/node/commit/cd1fb08810e895fe99862ac944c74dfd7574c5d4))
* **node:** stop unsigned sync notifies from queueing a sync ([#944](https://github.com/Twigpine/node/issues/944)) ([0a95ecf](https://github.com/Twigpine/node/commit/0a95ecf6cc610889141822dbecd8f642401f4226))
* **node:** store a push whose report leaves out a ref ([#976](https://github.com/Twigpine/node/issues/976)) ([0451fae](https://github.com/Twigpine/node/commit/0451fae42c3282bae880ed21705e966bcc031084))
* **node:** treat local gossip and mirror config failures as retryable ([#932](https://github.com/Twigpine/node/issues/932)) ([a243844](https://github.com/Twigpine/node/commit/a2438442b5c1d0df88343974cd692da65a4552f3))


### Performance Improvements

* **node:** check pushed branch tips with one git process ([#929](https://github.com/Twigpine/node/issues/929)) ([11415ff](https://github.com/Twigpine/node/commit/11415ff8c6f4c3bf85cd3498c079cd39bba5a306))
* **node:** drain the sync queue instead of ten repos per poll ([#953](https://github.com/Twigpine/node/issues/953)) ([294b946](https://github.com/Twigpine/node/commit/294b946153055467cd513c5cd775b218a0204496))
* **node:** probe peers concurrently in the gossip round ([#951](https://github.com/Twigpine/node/issues/951)) ([9aa5c6b](https://github.com/Twigpine/node/commit/9aa5c6ba1b32382ecdee5ef27c7caaed794dee36))
* **node:** skip tag chain reads when only blob paths are needed ([#934](https://github.com/Twigpine/node/issues/934)) ([7f8139f](https://github.com/Twigpine/node/commit/7f8139f68cfd3139b337c93a26bc115e9d7142bc))

## [0.10.1](https://github.com/Twigpine/node/compare/v0.10.0...v0.10.1) (2026-12-28)


### Bug Fixes

* **cli:** hold the keygraft lock during identity restore ([#918](https://github.com/Twigpine/node/issues/918)) ([2afcb63](https://github.com/Twigpine/node/commit/2afcb632c68b3fc20cfd47e51e9625d3b056890d))
* **cli:** keep the user's .gitignore rules on model publish ([#912](https://github.com/Twigpine/node/issues/912)) ([aebec3d](https://github.com/Twigpine/node/commit/aebec3d1fc257a56d2d7a284edfa41f78ce077f7))
* **cli:** speak MCP's stdio protocol ([#915](https://github.com/Twigpine/node/issues/915)) ([68bb3d0](https://github.com/Twigpine/node/commit/68bb3d08d7910d9385e2759b3423fd829b6a3267))
* **cli:** stop reporting success for things that did not happen ([#917](https://github.com/Twigpine/node/issues/917)) ([0d1a8a1](https://github.com/Twigpine/node/commit/0d1a8a1366344681b5f52fd9f79e8c6759238d76))
* **cli:** write recovered private files to the working tree ([#916](https://github.com/Twigpine/node/issues/916)) ([febfda8](https://github.com/Twigpine/node/commit/febfda8c6b7cd3c7713fc78d5e6d1d3530f152e3))
* **deps:** update axios in ANS-104 tooling ([#878](https://github.com/Twigpine/node/issues/878)) ([5fe24ac](https://github.com/Twigpine/node/commit/5fe24ac7e67ef91d8cba1c082973fc48c3c10fe5))
* **git-remote:** answer shallow fetches instead of hanging ([#911](https://github.com/Twigpine/node/issues/911)) ([5daab90](https://github.com/Twigpine/node/commit/5daab90ba9b1756944efa507c955f571bd202a72))
* **git-remote:** refuse push requests over 2 GiB before buffering them ([#896](https://github.com/Twigpine/node/issues/896)) ([e00c716](https://github.com/Twigpine/node/commit/e00c7164dd3a1a802a8e9ee799b44de8e7973aeb))
* **git-remote:** refuse remote URLs with unsafe owner or repository parts ([#894](https://github.com/Twigpine/node/issues/894)) ([253df60](https://github.com/Twigpine/node/commit/253df60dd38a05f8e7e2a8704b5c1ebc42cdec45))
* **icaptcha:** bound what the client reads and computes for the captcha service ([#895](https://github.com/Twigpine/node/issues/895)) ([6c3c265](https://github.com/Twigpine/node/commit/6c3c265648faf5369f2fba596d15ccc15d0e6ab0))
* **node:** apply bounty changes only to the claim they were checked against ([#910](https://github.com/Twigpine/node/issues/910)) ([d2b455c](https://github.com/Twigpine/node/commit/d2b455cb093c01a0cf6e12dd01bdeca69d718fdd))
* **node:** bound a bounty's deadline ([#905](https://github.com/Twigpine/node/issues/905)) ([98f59fe](https://github.com/Twigpine/node/commit/98f59fe4c4960859a9e2a73fef3a0b2c8b5a5276))
* **node:** bound GraphQL request bodies and WebSocket messages ([#897](https://github.com/Twigpine/node/issues/897)) ([53fd36b](https://github.com/Twigpine/node/commit/53fd36b7f4554e5a8032ada14f538556b4d322ed))
* **node:** bound what a sync trigger reads and queues ([#893](https://github.com/Twigpine/node/issues/893)) ([90bb86b](https://github.com/Twigpine/node/commit/90bb86b9fd81f0de02cfa1f0f942e59c16bdd063))
* **node:** check keygraft fork state and read in one snapshot ([#892](https://github.com/Twigpine/node/issues/892)) ([9c829d3](https://github.com/Twigpine/node/commit/9c829d383fe8ff12327ca6a7f449c560fcfc41b0))
* **node:** keep earned trust on push and re-registration ([#879](https://github.com/Twigpine/node/issues/879)) ([1cd0946](https://github.com/Twigpine/node/commit/1cd0946ad903ce62c707c7e31f665ad10d45c5d9))
* **node:** keep one visibility rule per scope ([#876](https://github.com/Twigpine/node/issues/876)) ([8ecb243](https://github.com/Twigpine/node/commit/8ecb24376a288e49f666c000e95df3da8052e783))
* **node:** keep unsigned ref-updates out of the public feeds ([#913](https://github.com/Twigpine/node/issues/913)) ([f56864c](https://github.com/Twigpine/node/commit/f56864c6c297210b25ee07ad2540bdcdafc37764))
* **node:** let an assignee finish a task on a mirrored repo ([#919](https://github.com/Twigpine/node/issues/919)) ([f89b806](https://github.com/Twigpine/node/commit/f89b806eaf24423bcb2e12a78d69498c0ba6c59e))
* **node:** rate limit public REST reads and page the repo list ([#914](https://github.com/Twigpine/node/issues/914)) ([b0f31a5](https://github.com/Twigpine/node/commit/b0f31a5c6b3177e964023a00f8bef89ebc70a23c))
* **node:** refuse a bounty claim by its creator ([#904](https://github.com/Twigpine/node/issues/904)) ([10609f8](https://github.com/Twigpine/node/commit/10609f80f2ed7d8260c38eaf319f77cbf6782bbf))
* **node:** resolve task-list quarantine through every stored slug spelling ([#923](https://github.com/Twigpine/node/issues/923)) ([f239aff](https://github.com/Twigpine/node/commit/f239aff07956046377ee2b24e6b02747a55a37a0))
* **node:** start new mirrors only from trusted nodes that host the repo ([#903](https://github.com/Twigpine/node/issues/903)) ([3597339](https://github.com/Twigpine/node/commit/3597339b3c1fedb144d150fb1385fa1a6e283cd8))


### Performance Improvements

* **node:** hash-join the root visibility rules ([#902](https://github.com/Twigpine/node/issues/902)) ([18af68f](https://github.com/Twigpine/node/commit/18af68f2257eaa1756cdaa2e02b431c594b52cea))
* **node:** read a repo's event feed through its index ([#908](https://github.com/Twigpine/node/issues/908)) ([b6e7ed1](https://github.com/Twigpine/node/commit/b6e7ed11a8168498094c5cdb3857b1889aa73bdf))
* **node:** skip sealing withheld blobs when IPFS is not configured ([#909](https://github.com/Twigpine/node/issues/909)) ([47f9a16](https://github.com/Twigpine/node/commit/47f9a160f62a96994157e8828d8c0d79fcdb7130))

## [0.10.0](https://github.com/Twigpine/node/compare/v0.9.1...v0.10.0) (2026-12-23)


### ⚠ BREAKING CHANGES

* **cli:** stop accepting signing keys and task tokens in argv ([#780](https://github.com/Twigpine/node/issues/780))

### Features

* **auth:** support native W3C ML-DSA did:key identities ([#839](https://github.com/Twigpine/node/issues/839)) ([91483a5](https://github.com/Twigpine/node/commit/91483a56f607b63de3ab511ad5181f7e343825d3))
* **auth:** verify keygraft post-quantum HTTP signatures ([#822](https://github.com/Twigpine/node/issues/822)) ([8502e1e](https://github.com/Twigpine/node/commit/8502e1e0bd4ede031ed86fba2a7a60e726e105cc))
* **cli:** bind and rotate keygraft post-quantum identities ([#828](https://github.com/Twigpine/node/issues/828)) ([ba6ad0f](https://github.com/Twigpine/node/commit/ba6ad0fe7205842bf94c84735b4a7cc1b121f854))
* **cli:** keygraft 0.2 offline identity recovery ([#830](https://github.com/Twigpine/node/issues/830)) ([94907cc](https://github.com/Twigpine/node/commit/94907cc44d6aab6d02be6813bcf0fed435f2886e))
* **cli:** verify keygraft identities against pinned witness receipts ([#869](https://github.com/Twigpine/node/issues/869)) ([e23fe43](https://github.com/Twigpine/node/commit/e23fe43e4db711a8611b7af986781f52ca6adcf4))
* **core:** optional keygraft post-quantum identity & artifact-signature adapter ([#800](https://github.com/Twigpine/node/issues/800)) ([33fb700](https://github.com/Twigpine/node/commit/33fb7000518850e15f19da2f1848785954721a09))
* **node:** add coarse tracing spans to sync, sweep, pin and git paths ([#817](https://github.com/Twigpine/node/issues/817)) ([231e9f3](https://github.com/Twigpine/node/commit/231e9f300fde2dc3a2b668446b5592a2a11e068a))
* **node:** issue and serve keygraft witness receipts ([#865](https://github.com/Twigpine/node/issues/865)) ([9bd85e7](https://github.com/Twigpine/node/commit/9bd85e7700ef6ccf7694c3f9bff82fc528077a9f))
* **node:** replicate keygraft logs over gossipsub ([#829](https://github.com/Twigpine/node/issues/829)) ([5be5167](https://github.com/Twigpine/node/commit/5be516757e55fb9ea02d1519a55a404cb74f915a))
* **node:** require established registrations for repo creation ([#835](https://github.com/Twigpine/node/issues/835)) ([7f909bd](https://github.com/Twigpine/node/commit/7f909bd32b76148f4848d4523624aa293fbb8c61))
* **node:** retain per-push ref certificates ([#832](https://github.com/Twigpine/node/issues/832)) ([e305a27](https://github.com/Twigpine/node/commit/e305a27ad07a37a2d672d461ed96c8cd63f84a7a))
* **node:** store and serve keygraft identity logs ([#821](https://github.com/Twigpine/node/issues/821)) ([32032f0](https://github.com/Twigpine/node/commit/32032f02511179caec596570c9d07f8e783ad434))
* **storage:** pluggable BlobStore and RepoArchive layer ([#766](https://github.com/Twigpine/node/issues/766)) ([bdaa54f](https://github.com/Twigpine/node/commit/bdaa54f52a5a1f9ee38bf035e444f1ff91b5cdf6))


### Bug Fixes

* **attest:** require trusted signer allowlists ([#779](https://github.com/Twigpine/node/issues/779)) ([f6cd369](https://github.com/Twigpine/node/commit/f6cd369356e4a3c53977061d439aff6b9dc0edfe))
* **cli:** accept owner/repo in PR commands ([#736](https://github.com/Twigpine/node/issues/736)) ([56a5f91](https://github.com/Twigpine/node/commit/56a5f919676fb5e12ca4f35283f33e9d8b43a5e8))
* **cli:** bound success JSON response bodies ([#734](https://github.com/Twigpine/node/issues/734)) ([3133a29](https://github.com/Twigpine/node/commit/3133a29ed999437f028bb4afa570998b58c5bf7b))
* **cli:** cap git remote and clone response reads ([#793](https://github.com/Twigpine/node/issues/793)) ([a6b1e4d](https://github.com/Twigpine/node/commit/a6b1e4d724e79a35ca283a7110c1588aa20d27e9))
* **cli:** check UCAN delegation expiry arithmetic ([#761](https://github.com/Twigpine/node/issues/761)) ([1fd627d](https://github.com/Twigpine/node/commit/1fd627d28b908622ca82dad95e729b9d231b309f))
* **cli:** encode PR URL path segments ([#744](https://github.com/Twigpine/node/issues/744)) ([7762eaa](https://github.com/Twigpine/node/commit/7762eaa69661611d28ccd8b7c46f0a6b30e94bcd))
* **cli:** encode remaining URL path and query segments ([#792](https://github.com/Twigpine/node/issues/792)) ([11da52a](https://github.com/Twigpine/node/commit/11da52a8cb44275a761602297539391e5bf67927))
* **cli:** keep the node's status when a signed error body is cut off ([#873](https://github.com/Twigpine/node/issues/873)) ([3093097](https://github.com/Twigpine/node/commit/30930978306a72adb1661a43649874ce760f0db0))
* **cli:** refuse model manifest paths that alter git behavior ([#853](https://github.com/Twigpine/node/issues/853)) ([8ad81ac](https://github.com/Twigpine/node/commit/8ad81ac15bc35b31d28534d84c1ddd015fb52545))
* **cli:** refuse option-shaped branch names before the sparse checkout ([#857](https://github.com/Twigpine/node/issues/857)) ([d09024f](https://github.com/Twigpine/node/commit/d09024f06158f0d571f2c06f75fba08d1b1ebdc4))
* **cli:** refuse symlinked release metadata paths in model publish ([#868](https://github.com/Twigpine/node/issues/868)) ([a7224d9](https://github.com/Twigpine/node/commit/a7224d906a54968975d3f7795edd4580846a1d3f))
* **cli:** report clone gateway discovery failures ([#730](https://github.com/Twigpine/node/issues/730)) ([1dc895f](https://github.com/Twigpine/node/commit/1dc895fa2a3980efb6c72cf53189021b3dee94a1))
* **cli:** run doctor transport and identity checks on agreement ([#737](https://github.com/Twigpine/node/issues/737)) ([d9e1485](https://github.com/Twigpine/node/commit/d9e1485b615a62b75f7de4b6d4d6dc39c05a4a5d))
* **cli:** sanitize agent and bounty terminal output ([#739](https://github.com/Twigpine/node/issues/739)) ([d32424f](https://github.com/Twigpine/node/commit/d32424f0c2d05c11090d4b61ee45a64aaa5177ca))
* **cli:** sanitize icaptcha prompt and add output completeness test ([#794](https://github.com/Twigpine/node/issues/794)) ([12baf54](https://github.com/Twigpine/node/commit/12baf544fb11daf074bc7964af2f5191be25fcdd))
* **cli:** sanitize issue, PR and profile text before printing it ([#687](https://github.com/Twigpine/node/issues/687)) ([a0160ff](https://github.com/Twigpine/node/commit/a0160ff3de96f031bf06db31371c2a7beee7a5ec))
* **cli:** sanitize node URL in doctor connectivity row ([#728](https://github.com/Twigpine/node/issues/728)) ([98cf943](https://github.com/Twigpine/node/commit/98cf943649841904f3b2c249683f6e4a6ee75442))
* **cli:** sanitize remaining terminal output ([#748](https://github.com/Twigpine/node/issues/748)) ([8633971](https://github.com/Twigpine/node/commit/8633971b8cd197eb5ec02b3da5d969c7877469ae))
* **cli:** sign [@authority](https://github.com/authority) in twigpine and git-remote-twigpine requests ([#797](https://github.com/Twigpine/node/issues/797)) ([aaa7caa](https://github.com/Twigpine/node/commit/aaa7caabd8260f3928c9ef1dbbb0c5e89f9e5628))
* **cli:** sign owner repo listings ([#731](https://github.com/Twigpine/node/issues/731)) ([7c74b38](https://github.com/Twigpine/node/commit/7c74b3865db74dd2c2b5d2d4d4e3dc0c0c9e1d45))
* **cli:** stop accepting signing keys and task tokens in argv ([#780](https://github.com/Twigpine/node/issues/780)) ([e46bfd8](https://github.com/Twigpine/node/commit/e46bfd88a25f5aff1badea8ac643b4cecd1ee3bc))
* **cli:** surface protected-branch read failures ([#806](https://github.com/Twigpine/node/issues/806)) ([858da19](https://github.com/Twigpine/node/commit/858da192b5c2f9c961afde17a65fd0d08df3dc95))
* **cli:** unify repo owner resolution ([#768](https://github.com/Twigpine/node/issues/768)) ([412e197](https://github.com/Twigpine/node/commit/412e197d61075a3fece07ec62f1fcf623e621146))
* **cli:** validate inventory OIDs before the encrypted-blob probe ([#854](https://github.com/Twigpine/node/issues/854)) ([eb6893b](https://github.com/Twigpine/node/commit/eb6893b35be94611d7b4c5631a77e8c375bba7c7))
* **cli:** verify the DID owner proof before trusting a registry record ([#825](https://github.com/Twigpine/node/issues/825)) ([511336d](https://github.com/Twigpine/node/commit/511336d0412d3910bef461985343032df41d978b))
* **core:** keep DID verification offline ([#789](https://github.com/Twigpine/node/issues/789)) ([4dd3af4](https://github.com/Twigpine/node/commit/4dd3af45c3fab39d08aea56cce29b6159cb6b2b5))
* **core:** refuse redirects that can rewrite signed writes ([#770](https://github.com/Twigpine/node/issues/770)) ([b2b878a](https://github.com/Twigpine/node/commit/b2b878a4bea833502ecef8e52783f77931a4b4be))
* **deps:** bump serde_json to clear RUSTSEC-2026-0649 and 0650 ([#697](https://github.com/Twigpine/node/issues/697)) ([3e8d42a](https://github.com/Twigpine/node/commit/3e8d42a6ebaf63a4a1f56029ea55f6dd545e87e5))
* **git-remote:** reject relative home paths for identity keys ([#760](https://github.com/Twigpine/node/issues/760)) ([c74e500](https://github.com/Twigpine/node/commit/c74e5007f8924ababa44c34a970c793179b7d968))
* **infra:** align Fly deploy waits with DB startup ([#777](https://github.com/Twigpine/node/issues/777)) ([06fec85](https://github.com/Twigpine/node/commit/06fec851fa6bb0e275bc26890866195ae50942b4))
* **install:** keep install.ps1 out of the caller's session and stop before replacing a program in use ([#719](https://github.com/Twigpine/node/issues/719)) ([25d1dbf](https://github.com/Twigpine/node/commit/25d1dbf40dcf28dff86099fa2427a6719f3ef819))
* **node:** add Retry-After to signature ledger 429s ([#742](https://github.com/Twigpine/node/issues/742)) ([0e2e699](https://github.com/Twigpine/node/commit/0e2e699a36bbb68c8df4210797ea1965d6203f41))
* **node:** allocate and insert PR numbers atomically per repo ([#699](https://github.com/Twigpine/node/issues/699)) ([dd15144](https://github.com/Twigpine/node/commit/dd15144a643e723a6ace144af4753f21889bcc15))
* **node:** authorize pin and anchor metadata listings ([#746](https://github.com/Twigpine/node/issues/746)) ([cf8ad21](https://github.com/Twigpine/node/commit/cf8ad2186071ed853891c016bbd1034c1a88ca2b))
* **node:** bind outbound peer HTTP signatures to the destination ([#834](https://github.com/Twigpine/node/issues/834)) ([f3207da](https://github.com/Twigpine/node/commit/f3207daf22d910421e6598c26d610faf1a76fa4d))
* **node:** bind request signatures to the target node with [@authority](https://github.com/authority) ([#689](https://github.com/Twigpine/node/issues/689)) ([6505d98](https://github.com/Twigpine/node/commit/6505d98507da75c4c391a1e3597e993f5d2522aa))
* **node:** bound auth request body buffering with a deadline ([#735](https://github.com/Twigpine/node/issues/735)) ([6025185](https://github.com/Twigpine/node/commit/6025185836557a6a727505eaa45065146bf13c41))
* **node:** bound concurrent outbound hostname lookups ([#771](https://github.com/Twigpine/node/issues/771)) ([750869e](https://github.com/Twigpine/node/commit/750869ef69281feace5cc8152ba6545fa5503c6e))
* **node:** bound GraphQL WebSocket connections ([#774](https://github.com/Twigpine/node/issues/774)) ([0b41661](https://github.com/Twigpine/node/commit/0b41661b124fe2927e6eff6a98228dc7415317f5))
* **node:** bound issue reads and report fork timeouts ([#764](https://github.com/Twigpine/node/issues/764)) ([a6e310a](https://github.com/Twigpine/node/commit/a6e310acd7506411e6f2d174e8c6bd6f5224cbf5))
* **node:** bound operator heartbeat RPC attempts ([#722](https://github.com/Twigpine/node/issues/722)) ([12b71ac](https://github.com/Twigpine/node/commit/12b71ace02a0b60c1ff7ca75e85241d325884ddd))
* **node:** bound profile writes and Pinata publication ([#745](https://github.com/Twigpine/node/issues/745)) ([443fbe7](https://github.com/Twigpine/node/commit/443fbe7f18e5fb14d39f177b1cec2f8d26363ecd))
* **node:** bound pull request merge git children ([#684](https://github.com/Twigpine/node/issues/684)) ([424690e](https://github.com/Twigpine/node/commit/424690efe25b6a6316a180aa32ecc6bb36a2e092))
* **node:** bound repo metric label cardinality ([#769](https://github.com/Twigpine/node/issues/769)) ([b59fafb](https://github.com/Twigpine/node/commit/b59fafbed3d24899c515cdfbe79d7d029b535110))
* **node:** bound the anonymous /stats repo count ([#675](https://github.com/Twigpine/node/issues/675)) ([b562d32](https://github.com/Twigpine/node/commit/b562d320dc3f0d1967e045b25eb57bec95152405))
* **node:** bound the Pinata pin permit's hold ([#690](https://github.com/Twigpine/node/issues/690)) ([1ba5337](https://github.com/Twigpine/node/commit/1ba53374a31e2fa2339d94da957e425283422af5))
* **node:** bound the ref-update feed gate load to scanned rows ([#682](https://github.com/Twigpine/node/issues/682)) ([854f160](https://github.com/Twigpine/node/commit/854f160fc8eb988fe40fad5143707001967152a5))
* **node:** bound webhook admission and repository hook count ([#775](https://github.com/Twigpine/node/issues/775)) ([e3ffad5](https://github.com/Twigpine/node/commit/e3ffad547bed74c054070c8822e902bb972f8b88))
* **node:** cache agent and push counts in stats ([#795](https://github.com/Twigpine/node/issues/795)) ([32d1d41](https://github.com/Twigpine/node/commit/32d1d4105e77c625bdcb32fe15230c2d02c0105d))
* **node:** cancel stalled db connect on shutdown and test degraded lifecycle ([#753](https://github.com/Twigpine/node/issues/753)) ([34ae1c7](https://github.com/Twigpine/node/commit/34ae1c7984c89ac9b0cf37d121e32bd5c79a9c3a))
* **node:** canonicalize purge slug cascades, writer locks, and cold-cache publish ([#788](https://github.com/Twigpine/node/issues/788)) ([1f0b795](https://github.com/Twigpine/node/commit/1f0b79566486a9637b14fb200cf003927a001449))
* **node:** cap peer metadata JSON responses in sync ([#743](https://github.com/Twigpine/node/issues/743)) ([2c4789e](https://github.com/Twigpine/node/commit/2c4789efcbe41a1f81104abcb4cc62ab2866951b))
* **node:** cap pull request diff reads ([#680](https://github.com/Twigpine/node/issues/680)) ([7dd4eac](https://github.com/Twigpine/node/commit/7dd4eac31d8d862bd247331fb652dbd3476e10f2))
* **node:** charge each /graphql/ws operation to the per-IP query budget ([#852](https://github.com/Twigpine/node/issues/852)) ([257d2d1](https://github.com/Twigpine/node/commit/257d2d14402c99022b6926856f54b688f1137a99))
* **node:** classify Postgres shutdown errors as retryable ([#741](https://github.com/Twigpine/node/issues/741)) ([0b91521](https://github.com/Twigpine/node/commit/0b9152168018857f00b41a31dbe3fdf0f00e4f8c))
* **node:** clean up unowned repos after a failed create insert ([#754](https://github.com/Twigpine/node/issues/754)) ([28e81c1](https://github.com/Twigpine/node/commit/28e81c1b8bb6c2491c4465777aaf7e44fed9951b))
* **node:** coalesce sync_queue batches per repo and origin ([#747](https://github.com/Twigpine/node/issues/747)) ([55333a2](https://github.com/Twigpine/node/commit/55333a29c6df8ab21fd03c367457541171668705))
* **node:** cover receive-pack advertisement storage HEAD faults ([#740](https://github.com/Twigpine/node/issues/740)) ([0dc3d20](https://github.com/Twigpine/node/commit/0dc3d208e549b43008c9f913e8917b6ba130e9d9))
* **node:** defer local IPFS object lists until pin admission ([#776](https://github.com/Twigpine/node/issues/776)) ([9948142](https://github.com/Twigpine/node/commit/9948142ad76b4baa14acc736442869740a0ecd64))
* **node:** defer sync rows after transient resolver failures ([#727](https://github.com/Twigpine/node/issues/727)) ([ae481b9](https://github.com/Twigpine/node/commit/ae481b9a205a3b431e13f5a463820146a34c9c57))
* **node:** defer transient origin sync failures ([#752](https://github.com/Twigpine/node/issues/752)) ([e54bc8c](https://github.com/Twigpine/node/commit/e54bc8c44d54d88d1d30acd6ddab7b6f428e5072))
* **node:** enforce origin visibility on peer mirrors ([#836](https://github.com/Twigpine/node/issues/836)) ([a6001ec](https://github.com/Twigpine/node/commit/a6001eca28a1345ec5d2b25d3450de55b63c5479))
* **node:** enforce the withheld recipient deadline ([#772](https://github.com/Twigpine/node/issues/772)) ([15a33df](https://github.com/Twigpine/node/commit/15a33df7873a67e7b89cd3f7dd011d32a80e3317))
* **node:** enforce visibility in REST tree and blob reads ([#844](https://github.com/Twigpine/node/issues/844)) ([196b732](https://github.com/Twigpine/node/commit/196b73253ba4ed49c03733fc14db69bb1ff8b449))
* **node:** fail closed when the iCaptcha key can't load ([#796](https://github.com/Twigpine/node/issues/796)) ([2e6ba2e](https://github.com/Twigpine/node/commit/2e6ba2ebb6afcebb361db14718ad5fd58d58b1e0))
* **node:** hold the recovery cursor when the encrypted seal batch truncates ([#814](https://github.com/Twigpine/node/issues/814)) ([9da2b92](https://github.com/Twigpine/node/commit/9da2b9287492e5ae824340eb5694d8212b2bf407))
* **node:** honor branch on commits endpoint ([#725](https://github.com/Twigpine/node/issues/725)) ([e8bc809](https://github.com/Twigpine/node/commit/e8bc809c273747b11d6e6481a88fe667fda46b5e))
* **node:** isolate promisor lazy-read Git config ([#750](https://github.com/Twigpine/node/issues/750)) ([dbbed8d](https://github.com/Twigpine/node/commit/dbbed8dc382c6008b69cfd60c886721588f1093e))
* **node:** isolate push admission budgets ([#833](https://github.com/Twigpine/node/issues/833)) ([23b516b](https://github.com/Twigpine/node/commit/23b516b771ae05258fb93c910d6bd526f9ac6f00))
* **node:** keep distinct-method ref updates visible ([#798](https://github.com/Twigpine/node/issues/798)) ([aace988](https://github.com/Twigpine/node/commit/aace988a3500c4eeb720ea40c67c373fad665625))
* **node:** keep git failure bodies opaque ([#805](https://github.com/Twigpine/node/issues/805)) ([dd85c79](https://github.com/Twigpine/node/commit/dd85c7980b26ba0d5866985a2febe6b1010c1134))
* **node:** keep private repo content private through forks ([#874](https://github.com/Twigpine/node/issues/874)) ([22ee24d](https://github.com/Twigpine/node/commit/22ee24d905200fcbc4728df6b54671af848d8a73))
* **node:** keep slow pushes alive past proxy idle timeouts ([#787](https://github.com/Twigpine/node/issues/787)) ([452cd30](https://github.com/Twigpine/node/commit/452cd30d99b975dc29a49e8becb1d7f278bef680))
* **node:** keep smart HTTP 500 bodies opaque ([#720](https://github.com/Twigpine/node/issues/720)) ([a0570a8](https://github.com/Twigpine/node/commit/a0570a87bf2b633c13ea5c99c0832fb88cf1d128))
* **node:** neutralize blob content types ([#855](https://github.com/Twigpine/node/issues/855)) ([aa40e76](https://github.com/Twigpine/node/commit/aa40e76819031be4532cda164989e4f28006b387))
* **node:** never drop the destination binding on a peer's answer ([#841](https://github.com/Twigpine/node/issues/841)) ([#845](https://github.com/Twigpine/node/issues/845)) ([e61abb3](https://github.com/Twigpine/node/commit/e61abb31aa60ac3999314cc1981283753827593f))
* **node:** paginate the issue list and follow the cursor in the CLI ([#827](https://github.com/Twigpine/node/issues/827)) ([f92c656](https://github.com/Twigpine/node/commit/f92c6564e6373dc8c00a8163fd19e316742609c3))
* **node:** propagate tree listing errors ([#765](https://github.com/Twigpine/node/issues/765)) ([e122710](https://github.com/Twigpine/node/commit/e1227100faa605e1cd6e8c39918182a5bb4a001b))
* **node:** read pkt-line OIDs at the push's object format ([#749](https://github.com/Twigpine/node/issues/749)) ([b1866aa](https://github.com/Twigpine/node/commit/b1866aa99d27bbcb40a70317177a86dc15d6bb88))
* **node:** record the coalesced sync batch size ([#820](https://github.com/Twigpine/node/issues/820)) ([ac3759c](https://github.com/Twigpine/node/commit/ac3759c52d3a8411d675e178486d198eecc1dcef))
* **node:** refuse cold reads retryably when the object-storage HEAD fails ([#723](https://github.com/Twigpine/node/issues/723)) ([76f0535](https://github.com/Twigpine/node/commit/76f05359cd170dde89fd38face490d460f143986))
* **node:** refuse special-purpose IP literals in peer URL validation ([#856](https://github.com/Twigpine/node/issues/856)) ([3fd66b5](https://github.com/Twigpine/node/commit/3fd66b5d6679b0329785e56267ecc9f237e69934))
* **node:** reject ambiguous agent DID prefixes ([#732](https://github.com/Twigpine/node/issues/732)) ([6ee7217](https://github.com/Twigpine/node/commit/6ee7217f2916f3a70623b5a012c04751cada3e39))
* **node:** reject invalid heartbeat interval hours ([#721](https://github.com/Twigpine/node/issues/721)) ([831f9f1](https://github.com/Twigpine/node/commit/831f9f191bd3e05c6500c967947e844506138acc))
* **node:** reject private replica URLs ([#778](https://github.com/Twigpine/node/issues/778)) ([0d086fe](https://github.com/Twigpine/node/commit/0d086fef4accffeab56ebfdfd9ea6047a538bda6))
* **node:** reject raw GraphQL resolver errors at compile time ([#773](https://github.com/Twigpine/node/issues/773)) ([3124d05](https://github.com/Twigpine/node/commit/3124d0574d916527e1b845d5eb14fbcd4928996c))
* **node:** retain pusher evidence on ref certificates ([#791](https://github.com/Twigpine/node/issues/791)) ([5654aa8](https://github.com/Twigpine/node/commit/5654aa89fd829e8680ae3a39abf0cca57564f0e6))
* **node:** serialize sync publication with repo writers ([#756](https://github.com/Twigpine/node/issues/756)) ([bae2029](https://github.com/Twigpine/node/commit/bae2029b4ddfdba2dcf0e28dd2822ba216a2649d))
* **node:** share compatible DNS pins across mirror workers ([#738](https://github.com/Twigpine/node/issues/738)) ([8217f58](https://github.com/Twigpine/node/commit/8217f5867bb6a4f5072a718de046f69a3f7e87b5))
* **node:** sign and verify DHT DID records ([#785](https://github.com/Twigpine/node/issues/785)) ([b3c6951](https://github.com/Twigpine/node/commit/b3c6951504ff21d91fbc786f22bfa3c7e53c777b))
* **node:** sign Arweave ref anchors and verify them by item ID ([#831](https://github.com/Twigpine/node/issues/831)) ([30a1c0f](https://github.com/Twigpine/node/commit/30a1c0f64239ff846b51b5d88d023eecfb600ccb))
* **node:** single-flight the cold repo download and stream it to disk ([#683](https://github.com/Twigpine/node/issues/683)) ([2301ee8](https://github.com/Twigpine/node/commit/2301ee8c4f7b64e4e420ba7356cc0604c5f5740b))
* **node:** stabilize create-only backfill snapshots ([#751](https://github.com/Twigpine/node/issues/751)) ([c46a536](https://github.com/Twigpine/node/commit/c46a5369d3f252c2ddc53a706bf700e707aca0e7))
* **node:** stream REST blob reads from a spool file ([#846](https://github.com/Twigpine/node/issues/846)) ([ae3a726](https://github.com/Twigpine/node/commit/ae3a7262b20ce9b2b6fdcedb2fd73cb5f5fe8e9f))
* **node:** surface GraphQL subscription lag errors ([#733](https://github.com/Twigpine/node/issues/733)) ([e0dd483](https://github.com/Twigpine/node/commit/e0dd48342d813a66f5666c1fbe96494e13d3fcb8))
* **node:** update peer_git_config test calls on main ([#767](https://github.com/Twigpine/node/issues/767)) ([ad57ba2](https://github.com/Twigpine/node/commit/ad57ba23934ae4bf068fa50d866261581335aa51))
* **node:** use configured Git for repository initialization ([#755](https://github.com/Twigpine/node/issues/755)) ([db3142e](https://github.com/Twigpine/node/commit/db3142edbd82160387b3e42a663db15faecae78a)), closes [#421](https://github.com/Twigpine/node/issues/421)
* **node:** validate replication CIDs before calling Kubo ([#724](https://github.com/Twigpine/node/issues/724)) ([ca1b19a](https://github.com/Twigpine/node/commit/ca1b19aee0e51c05a682231b766a4fa123b345fb))
* **node:** wait for done before sending withheld fetch packs ([#763](https://github.com/Twigpine/node/issues/763)) ([005229e](https://github.com/Twigpine/node/commit/005229e2da67f25fd9c5b995724e3cf5825374d1))


### Performance Improvements

* **node:** add opt-in keyset pagination to PR list endpoint ([#698](https://github.com/Twigpine/node/issues/698)) ([25f0042](https://github.com/Twigpine/node/commit/25f0042689d8b419a724f78e2bb4894b2887a934))
* **node:** fetch only merged PR fields for changelogs ([#700](https://github.com/Twigpine/node/issues/700)) ([b928fcb](https://github.com/Twigpine/node/commit/b928fcb547ec268653d88da127217a9e470cd043))
* **node:** move changelog git reads off async workers ([#693](https://github.com/Twigpine/node/issues/693)) ([e328080](https://github.com/Twigpine/node/commit/e3280801f529b6175404776684fc1c25fdf42d69))
* **node:** move issue create and comment Git off async workers ([#729](https://github.com/Twigpine/node/issues/729)) ([18f78d2](https://github.com/Twigpine/node/commit/18f78d2e5a45c8c26a93b0fe6c994fb0c6e095bc))
* **node:** move PR merge Git off async workers ([#718](https://github.com/Twigpine/node/issues/718)) ([1f03947](https://github.com/Twigpine/node/commit/1f039471bcbf924ff37bd2155df7ee1d418befb6))
* **node:** normalize the visibility path once per check ([#861](https://github.com/Twigpine/node/issues/861)) ([fcea1c7](https://github.com/Twigpine/node/commit/fcea1c764efa67a3a8085c66427cf76fbddb40e7))
* **node:** scope bounty stats to repos with bounties ([#726](https://github.com/Twigpine/node/issues/726)) ([930de3b](https://github.com/Twigpine/node/commit/930de3b62b87a79a453dd22e48fe22680bcd82f7))
* **node:** walk commit history once per cursor page ([#691](https://github.com/Twigpine/node/issues/691)) ([6a383af](https://github.com/Twigpine/node/commit/6a383af799abc3b33efe3531db77b43aa7392870))

## [0.9.1](https://github.com/Twigpine/node/compare/v0.9.0...v0.9.1) (2026-12-04)


### Bug Fixes

* authenticate Arweave encrypted recovery manifests ([#671](https://github.com/Twigpine/node/issues/671)) ([8473b29](https://github.com/Twigpine/node/commit/8473b2939ec6c91e47c35f9ff106f87ae1d755c7))

## [0.9.0](https://github.com/Twigpine/node/compare/v0.8.1...v0.9.0) (2026-12-03)


### ⚠ BREAKING CHANGES

* **node:** remove inert public_read flag ([#651](https://github.com/Twigpine/node/issues/651))

### Features

* **cli:** npm twigpine cli ([#615](https://github.com/Twigpine/node/issues/615)) ([17395b4](https://github.com/Twigpine/node/commit/17395b4f83ac280a2e7a6ec17f4d3b86947bb2a3))
* **node:** add model hosting storage and format foundation ([#620](https://github.com/Twigpine/node/issues/620)) ([55b2c9e](https://github.com/Twigpine/node/commit/55b2c9e2f1b5eda4db44478615d53f41d92a8236))
* **node:** add the HF read surface, release durability, and model fetch ([#623](https://github.com/Twigpine/node/issues/623)) ([c6211b1](https://github.com/Twigpine/node/commit/c6211b1002a1d527db0168877b95030e9fa6f18a))
* **node:** model release publishing and ingest ([#631](https://github.com/Twigpine/node/issues/631)) ([ec99a17](https://github.com/Twigpine/node/commit/ec99a1712ba6a23ff68d1d82d83b996b4b8e1c11))
* **node:** repo tags, homepage field and commit paging ([#626](https://github.com/Twigpine/node/issues/626)) ([#628](https://github.com/Twigpine/node/issues/628)) ([3f765e3](https://github.com/Twigpine/node/commit/3f765e3d169a4e64b2cff57bd4c1449a00d36253))


### Bug Fixes

* **deps:** apply Debian package updates in Docker images ([#658](https://github.com/Twigpine/node/issues/658)) ([ed1b0b2](https://github.com/Twigpine/node/commit/ed1b0b20119392a5c2041f0db1f1a81f92139b07))
* **deps:** bump url to 2.5.9 for RUSTSEC-2026-0592 ([#630](https://github.com/Twigpine/node/issues/630)) ([6872d77](https://github.com/Twigpine/node/commit/6872d77b93b085780e9f73be7a8ce062e0adda17))
* **deps:** remove the yanked core2 dependency ([#655](https://github.com/Twigpine/node/issues/655)) ([ec8a0c6](https://github.com/Twigpine/node/commit/ec8a0c6dee2ae051fbc06efb9dfd0615971e7aa9))
* **deps:** replace the yanked spin 0.9.8 release ([#656](https://github.com/Twigpine/node/issues/656)) ([ef86c5e](https://github.com/Twigpine/node/commit/ef86c5edc060d339b4f083ae6cf836658276f5b4))
* **deps:** update anyhow for RUSTSEC-2026-0190 ([#652](https://github.com/Twigpine/node/issues/652)) ([b416719](https://github.com/Twigpine/node/commit/b4167199233a83c0059cffb5fa2cd8c987e1b286))
* **deps:** update event-listener for RUSTSEC-2026-0221 ([#653](https://github.com/Twigpine/node/issues/653)) ([03fe9c6](https://github.com/Twigpine/node/commit/03fe9c67578e1851725bff1d2f74a6af2f2fed50))
* **deps:** update rustix for RUSTSEC-2026-0486 ([#654](https://github.com/Twigpine/node/issues/654)) ([e4e5f36](https://github.com/Twigpine/node/commit/e4e5f36edee5a37c134e50b8506da5a4e0a0e0d1))
* **deps:** update ws in ANS-104 tooling ([#672](https://github.com/Twigpine/node/issues/672)) ([c20cc20](https://github.com/Twigpine/node/commit/c20cc20340ef47447573da1a3607351b85ee66ae))
* **git:** validate literal branch refs and node URLs ([#673](https://github.com/Twigpine/node/issues/673)) ([cc9ad3f](https://github.com/Twigpine/node/commit/cc9ad3f86f2bd41728ecd8f1515db47c1088b2ca))
* **node:** bound anonymous DID resolution lookups ([#665](https://github.com/Twigpine/node/issues/665)) ([84e112f](https://github.com/Twigpine/node/commit/84e112fb6e2ea189467727d620358b82b4ac2f53))
* **node:** bound peer-supplied ref-update ingest ([#635](https://github.com/Twigpine/node/issues/635)) ([63162ad](https://github.com/Twigpine/node/commit/63162add21684db2963306c8738c0f2fa3aa0fae))
* **node:** bound the git read queue wait ([#664](https://github.com/Twigpine/node/issues/664)) ([475c5f6](https://github.com/Twigpine/node/commit/475c5f65771346ac67c46337fcb909e987ffdd0d))
* **node:** bound the issue close git children by the lock-hold deadline ([#632](https://github.com/Twigpine/node/issues/632)) ([de19846](https://github.com/Twigpine/node/commit/de1984671064b85272396d0c6d65b43833eafa10))
* **node:** bound the write guard's lock-pool hold with a lock-hold deadline ([#613](https://github.com/Twigpine/node/issues/613)) ([721429a](https://github.com/Twigpine/node/commit/721429a8b09fd997cc20d74df806613bd1e9e135))
* **node:** cap the encrypted-blob serve and its envelope reads ([#640](https://github.com/Twigpine/node/issues/640)) ([91c24ae](https://github.com/Twigpine/node/commit/91c24aeb055b04ef811d7062d335df5a2a151295))
* **node:** do not replicate from mirror rows whose visibility rules were never synced ([#633](https://github.com/Twigpine/node/issues/633)) ([14c0946](https://github.com/Twigpine/node/commit/14c0946c2020d9761289d421679a2dc195eab90a))
* **node:** make a signed GraphQL mutation single-use through the signature ledger ([#649](https://github.com/Twigpine/node/issues/649)) ([d4cbdb3](https://github.com/Twigpine/node/commit/d4cbdb3e13e9320458c9a1e1c8bc9326b380b4af))
* **node:** pin mirror syncs to their recorded origin ([#637](https://github.com/Twigpine/node/issues/637)) ([c7271f9](https://github.com/Twigpine/node/commit/c7271f9fa0eb493a2d9b70137ae263bde42f9f08))
* **node:** refuse non-public resolved addresses on outbound clients ([#612](https://github.com/Twigpine/node/issues/612)) ([7544cbd](https://github.com/Twigpine/node/commit/7544cbd6972cb7af2a5977e41361883076ec7e14))
* **node:** serve stored readiness from the peer ping route ([#641](https://github.com/Twigpine/node/issues/641)) ([1ba71bc](https://github.com/Twigpine/node/commit/1ba71bcd66a86128919ff1d6d07f70617a385897))
* **node:** sort changelog events by time ([#670](https://github.com/Twigpine/node/issues/670)) ([7ee22a8](https://github.com/Twigpine/node/commit/7ee22a831ba6207220cc59b4a9d5a0deb286361d))
* **node:** use libcurl-compatible DNS pins for upstream mirror ([#619](https://github.com/Twigpine/node/issues/619)) ([#638](https://github.com/Twigpine/node/issues/638)) ([44e370b](https://github.com/Twigpine/node/commit/44e370b72f9fa3d543c130286e4c4c6385a94aa7))
* **node:** verify proxy socket peers before trusting forwarded client IPs ([#634](https://github.com/Twigpine/node/issues/634)) ([6168c55](https://github.com/Twigpine/node/commit/6168c5593bcc89d869a28ef5ded2e356e2a73019))
* restore the main build and clear the RUSTSEC-2026-0620 audit failure ([#643](https://github.com/Twigpine/node/issues/643)) ([fe6f63d](https://github.com/Twigpine/node/commit/fe6f63dc507e8dbb927fd82fee96c11c87a7ceb5))
* stabilize repo listing order for tied timestamps ([#668](https://github.com/Twigpine/node/issues/668)) ([83f934d](https://github.com/Twigpine/node/commit/83f934d56f6229ea7eee2380cc2a9056ca6821ef))


### Performance Improvements

* batch git issue listing reads ([#647](https://github.com/Twigpine/node/issues/647)) ([732459f](https://github.com/Twigpine/node/commit/732459f4d56311acb5107cdc7fce1d38291e9f1a))
* batch repo-read gate lookups ([#661](https://github.com/Twigpine/node/issues/661)) ([23635a9](https://github.com/Twigpine/node/commit/23635a9764aa9cf1319870ee92a5cd660238e389))
* move issue-list git reads off async workers ([#663](https://github.com/Twigpine/node/issues/663)) ([617e876](https://github.com/Twigpine/node/commit/617e87630ea9cbb6056afea369693aae80436dac))
* move PR diff reads off async workers ([#669](https://github.com/Twigpine/node/issues/669)) ([c9eb5b0](https://github.com/Twigpine/node/commit/c9eb5b0f3af6e94d195eee8e8babbe976fa953c6))


### Code Refactoring

* **node:** remove inert public_read flag ([#651](https://github.com/Twigpine/node/issues/651)) ([b1f0a96](https://github.com/Twigpine/node/commit/b1f0a961e9ce037ebe428f54ffe18a50bd527066))

## [0.8.1](https://github.com/Twigpine/node/compare/v0.8.0...v0.8.1) (2026-11-18)


### Bug Fixes

* **ci:** build the Apple Silicon release binary on macos-15 ([#610](https://github.com/Twigpine/node/issues/610)) ([22808ea](https://github.com/Twigpine/node/commit/22808eaea247e0268935a374b3dbd87057cf2415))

## [0.8.0](https://github.com/Twigpine/node/compare/v0.7.1...v0.8.0) (2026-11-18)


### ⚠ BREAKING CHANGES

* rename the crates, binaries and CLI command to Twigpine ([#606](https://github.com/Twigpine/node/issues/606))
* **node:** Ucan::verify_chain returns Result<Did> instead of Result<()>.
* **node:** pending_ref_transitions.first_ref_name is dropped. Callers that read or write that column must move to receive_pack_requests.accepted_ordinal.
* **node:** gate agent-task reads behind visibility rules ([#553](https://github.com/Twigpine/node/issues/553))
* **node:** the GraphQL `repos` field now returns an error instead of the full list when more than MAX_VISIBLE_REPO_PAGE_SIZE (200) repositories are visible; larger lists must use `reposPage` with `limit`/`after`. Repository names are additionally limited to 100 bytes at creation, fork, and mirror-registration time.
* **node:** gl cert show <id> --verify now requires --expect-node <did>; the node's self-reported DID is no longer trusted as a cert anchor.
* **node:** `git-receive-pack` now rejects a push whose authenticated DID is not the repo owner, returning 403 before any ref update is applied. Delegated and CI keys count as non-owners: a UCAN `git/push` capability is verified but not yet honored for authorization, so an agent pushing under its own DID cannot push while this is on. Set `GITLAWB_ENFORCE_OWNER_PUSH=false` during a rolling upgrade, or have automation push as the repo owner, until scoped collaborator / UCAN-delegated push rights land.

### Features

* accept the twigpine:// scheme and rename names nothing compares ([#609](https://github.com/Twigpine/node/issues/609)) ([1027f4c](https://github.com/Twigpine/node/commit/1027f4c5b52eb2f0297f0b6bd63e3209616c20f7))
* add push, fetch, and sync latency metrics ([#580](https://github.com/Twigpine/node/issues/580)) ([5a7576b](https://github.com/Twigpine/node/commit/5a7576b682e1fc2566c25b09a1b69edf85e836cb))
* **core:** carry the resumed candidate's identity in the scan token ([2656718](https://github.com/Twigpine/node/commit/2656718916ab9c68dd7fccb8f6fba8bba6b43e82))
* **node,git:** cap concurrent served git ops with a 503 load-shed ([#62](https://github.com/Twigpine/node/issues/62)) ([5981257](https://github.com/Twigpine/node/commit/5981257be582fe1d39980bb2b1b3ff5c98448e84))
* **node:** add a commit status reporting surface ([#304](https://github.com/Twigpine/node/issues/304)) ([d4895ef](https://github.com/Twigpine/node/commit/d4895ef372d09e3eb326612f7e0bbb7bedd217d2))
* **node:** add scheduled inbound mirror worker ([#555](https://github.com/Twigpine/node/issues/555)) ([209618a](https://github.com/Twigpine/node/commit/209618a2feb1157a5bd685282de3b68a64e3882b))
* **node:** anchor the UCAN proof chain and honour delegated git/push ([#567](https://github.com/Twigpine/node/issues/567)) ([3a0d91a](https://github.com/Twigpine/node/commit/3a0d91a80176945ab711d442ca2d8acc95062b80))
* **node:** per-IP write-surface rate brake + purge-spam admin tool ([#196](https://github.com/Twigpine/node/issues/196)) ([6f99019](https://github.com/Twigpine/node/commit/6f990197eaf39ac241e4915774ddaea9379ea5f6))
* **node:** persist upstream mirror configuration and transition state ([#538](https://github.com/Twigpine/node/issues/538)) ([0e5a160](https://github.com/Twigpine/node/commit/0e5a1608e21f4859b2919307287747263f9fa8d0))
* rename the crates, binaries and CLI command to Twigpine ([#606](https://github.com/Twigpine/node/issues/606)) ([0d02b26](https://github.com/Twigpine/node/commit/0d02b26204594b856e67947fb1dbaf43dc3ec27a))
* settings, key folder and headers take the Twigpine names ([#608](https://github.com/Twigpine/node/issues/608)) ([334762d](https://github.com/Twigpine/node/commit/334762dde42c7e233984967d80f873f90fb70f15))


### Bug Fixes

* **api,sync:** Delimit positional arguments in git clone mirror invocations ([#539](https://github.com/Twigpine/node/issues/539)) ([0cdb4bc](https://github.com/Twigpine/node/commit/0cdb4bcc7c4f7b0eb997fc5ea26981b1e0e26e3c))
* **attest:** bound did:key method-id length before base58 decode ([#360](https://github.com/Twigpine/node/issues/360)) ([#535](https://github.com/Twigpine/node/issues/535)) ([9b915b0](https://github.com/Twigpine/node/commit/9b915b09a7c727af15c5c520107403b9dc93d35a))
* **attest:** make verify_all lenient under RequireAll ([#359](https://github.com/Twigpine/node/issues/359)) ([#532](https://github.com/Twigpine/node/issues/532)) ([db98b39](https://github.com/Twigpine/node/commit/db98b3957a15eff9e9f286f8a2d084d8e731fcdb))
* **attest:** use strict Ed25519 verification with regression test ([1fcbbbd](https://github.com/Twigpine/node/commit/1fcbbbd89c027ae7d1d903f705631d94f8dfbadc))
* **ci:** add tested release tag resolver ([1b65f70](https://github.com/Twigpine/node/commit/1b65f70403ab47ced8c2828745c1c79c89a185e4))
* **ci:** recognize namespaced test attributes in pr-triage's needs-tests check ([1989fcc](https://github.com/Twigpine/node/commit/1989fcca112d0efb56978efe09d9a836afa7cb59))
* **ci:** reject unsafe release dispatch tags ([7b365b0](https://github.com/Twigpine/node/commit/7b365b0dc3ef3b5e3d14fd62bccc434e57200612))
* **ci:** reject unsafe release dispatch tags ([0b990d6](https://github.com/Twigpine/node/commit/0b990d687f0eb379b62eb600ede2a6233017e419))
* **core:** cap the blinded recipient scan in open_blob ([#419](https://github.com/Twigpine/node/issues/419)) ([#440](https://github.com/Twigpine/node/issues/440)) ([2450bbd](https://github.com/Twigpine/node/commit/2450bbd9e962f47b374b07932a1ff3fc969b9427))
* **core:** compute created-skew in checked arithmetic ([#358](https://github.com/Twigpine/node/issues/358)) ([#545](https://github.com/Twigpine/node/issues/545)) ([61d8a4f](https://github.com/Twigpine/node/commit/61d8a4f8f1503ca0b088a039802a8999d305642d))
* **core:** count distinct signer DIDs in certificate threshold check ([3993fd1](https://github.com/Twigpine/node/commit/3993fd1f5daacbebb8f8e2c62af8856c493ec87a))
* **core:** Count distinct signer DIDs in certificate threshold check ([50d3cbb](https://github.com/Twigpine/node/commit/50d3cbbe97f77b3cab9fab220add9f3a0d0dbc2f))
* **core:** enforce strict RFC 8032 Ed25519 signature verification ([425ebf4](https://github.com/Twigpine/node/commit/425ebf40e7737f44c5fe4e9dc8995c8aeb074ce1))
* **core:** ignore invalid signatures in satisfies_threshold ([#349](https://github.com/Twigpine/node/issues/349)) ([#554](https://github.com/Twigpine/node/issues/554)) ([0919cf7](https://github.com/Twigpine/node/commit/0919cf7c621e360fbdacf6b9162d46620edc0f86))
* **core:** put the redirect predicate behind a feature so core stays lean ([c82a70a](https://github.com/Twigpine/node/commit/c82a70ab21a21192b2579693b7d7c13aeb8a4d20))
* **core:** refuse a redirect that rewrites the signed request-target ([5c0d6f3](https://github.com/Twigpine/node/commit/5c0d6f32522adea8f167f8e445a26377b6fe3963))
* **core:** reject small-order Ed25519 keys at DID resolution and before X25519 ([#314](https://github.com/Twigpine/node/issues/314)) ([86c544a](https://github.com/Twigpine/node/commit/86c544a577f28efb2341a53d4faa6b54d1c8b919))
* **core:** reject zero threshold, canonicalize did:key, document replay ([#509](https://github.com/Twigpine/node/issues/509)) ([#540](https://github.com/Twigpine/node/issues/540)) ([b4a3122](https://github.com/Twigpine/node/commit/b4a3122500e87d0b84aa3b116171de070188a6bd))
* **core:** share the origin-scoped redirect rule with the git helper ([ba44a01](https://github.com/Twigpine/node/commit/ba44a018ec8945b447977d89fc6a10d98fc1bb7b))
* **core:** use strict Ed25519 signature verification ([a6c13be](https://github.com/Twigpine/node/commit/a6c13be15b1421f3791e49a8219ea739f1e3ec6e))
* **deps:** bump aws-smithy-json to 0.62.7 (GHSA-8ffr-xgwf-xj56) ([#516](https://github.com/Twigpine/node/issues/516)) ([151d688](https://github.com/Twigpine/node/commit/151d68838743a96198879b3154cfbaedca04c3cd))
* **deps:** bump follow-redirects and override ws in scripts/ ([#525](https://github.com/Twigpine/node/issues/525)) ([a23c81d](https://github.com/Twigpine/node/commit/a23c81d75ae0a7567905ca9ad093bc9ad7c5adcf))
* **deps:** bump libp2p to pick up hickory 0.26 and serde_with 3.22 ([#518](https://github.com/Twigpine/node/issues/518)) ([623b600](https://github.com/Twigpine/node/commit/623b600835d717fcfdab36af116dd4b9a92a92cd)), closes [#76](https://github.com/Twigpine/node/issues/76)
* **deps:** bump quinn-udp to 0.5.16 (RUSTSEC-2026-0538) ([#589](https://github.com/Twigpine/node/issues/589)) ([4a921eb](https://github.com/Twigpine/node/commit/4a921eb53dec0675dc35588319ba6328ca46dc89))
* **deps:** resolve cargo audit failures on main ([#514](https://github.com/Twigpine/node/issues/514)) ([4d024e0](https://github.com/Twigpine/node/commit/4d024e01bcf25c93a3b878ac50e6435575dcc5f4))
* **git-remote:** abort fetch on EOF without POSTing; harden the real-git test harness ([#192](https://github.com/Twigpine/node/issues/192)) ([1cb930c](https://github.com/Twigpine/node/commit/1cb930cbd57ea5d232edddc8e50dc94fab4362a5))
* **git-remote:** drive multi-round fetch as a v0 stateless-RPC client loop ([#117](https://github.com/Twigpine/node/issues/117)) ([5fdf155](https://github.com/Twigpine/node/commit/5fdf155c7fd7398f61c200c256cb7327729f378a))
* **git-remote:** drive multi-round fetch as a v0 stateless-RPC client loop ([#117](https://github.com/Twigpine/node/issues/117)) ([a64b141](https://github.com/Twigpine/node/commit/a64b14150dfb7e369c16e5fab98375ba0ce38404))
* **git-remote:** normalize the shim's accepted socket to blocking ([10e0840](https://github.com/Twigpine/node/commit/10e0840dd95204d2b8faa1c594808e2ad57bc9c4))
* **git-remote:** normalize the shim's accepted socket to blocking ([#192](https://github.com/Twigpine/node/issues/192)) ([8d7f95f](https://github.com/Twigpine/node/commit/8d7f95fd63769ef30540f216190e1bb52ccd4f69))
* **git-remote:** refuse a plaintext node off this machine unless opted in ([#414](https://github.com/Twigpine/node/issues/414)) ([f545bd5](https://github.com/Twigpine/node/commit/f545bd52e4e258fa1cbe19e1f74935a9c56f97a3))
* **git-remote:** reject malformed pkt-line length headers instead of flushing ([8c04043](https://github.com/Twigpine/node/commit/8c04043fb56b5030a0aa6b328c91f20173352aa6))
* **git-remote:** skip content-free flush rounds in the fetch loop ([#117](https://github.com/Twigpine/node/issues/117)) ([68ba492](https://github.com/Twigpine/node/commit/68ba49267c8d65169ab9adf0552761f87baba4c1))
* **git-remote:** stop waiting on EOF for a delete-only push ([#442](https://github.com/Twigpine/node/issues/442)) ([c2e175d](https://github.com/Twigpine/node/commit/c2e175d2222975eccb4776447268e8678fd48ba4))
* **gl:** accept the resume token the incomplete-scan message tells you to pass ([181f617](https://github.com/Twigpine/node/commit/181f6178a0e0f5b9506093fa7579ad6ef8dd2ff5))
* **gl:** assert 404 verdict and harden transport error handling in whoami ([#220](https://github.com/Twigpine/node/issues/220)) ([a329174](https://github.com/Twigpine/node/commit/a3291741757038307e61d3952e6c20aa4901c8a3))
* **gl:** assert whoami 404 verdict and preserve transport error cause ([#220](https://github.com/Twigpine/node/issues/220)) ([b4007a5](https://github.com/Twigpine/node/commit/b4007a5e005c63aa0c083b969cd8b5f65b918adb))
* **gl:** close two completeness-gate escapes; surface the node's error key ([6b2c53b](https://github.com/Twigpine/node/commit/6b2c53bbb86bcb35a54ef2edd2078e8f208263a6))
* **gl:** derive View: URL from node instead of hardcoding gitlawb.com ([#370](https://github.com/Twigpine/node/issues/370)) ([#549](https://github.com/Twigpine/node/issues/549)) ([d84c445](https://github.com/Twigpine/node/commit/d84c445f94c05e43994c8199bb8e4cd432554fbc))
* **gl:** follow scan continuations in gl ipfs get, bounded three ways ([9a8d190](https://github.com/Twigpine/node/commit/9a8d190492315cf767807dd1a98470debff4bd25))
* **gl:** make doctor diagnose the node the git transport will use ([#394](https://github.com/Twigpine/node/issues/394)) ([c963f79](https://github.com/Twigpine/node/commit/c963f79b4df684b80057de878c61d3e854a23899))
* **gl:** make doctor exit non-zero on Fail-class checks ([#357](https://github.com/Twigpine/node/issues/357)) ([#547](https://github.com/Twigpine/node/issues/547)) ([42cc893](https://github.com/Twigpine/node/commit/42cc893fb3af17468767cd8c6722894cd4ef7e44))
* **gl:** only report registered: false on 404 in whoami ([#220](https://github.com/Twigpine/node/issues/220)) ([21c74c6](https://github.com/Twigpine/node/commit/21c74c65d985200221489fa342d7419e8626362f))
* **gl:** only report registered: false on 404 in whoami ([#220](https://github.com/Twigpine/node/issues/220)) ([fd78cfa](https://github.com/Twigpine/node/commit/fd78cfa3ad0e7997b284371a55b7fb52753236d1))
* **gl:** only report registered: false on 404 in whoami ([#220](https://github.com/Twigpine/node/issues/220)) ([3cc15cf](https://github.com/Twigpine/node/commit/3cc15cf7247396ab1efcd279d3dd51dd8deaf014))
* **gl:** only report registered: false on 404 in whoami ([#220](https://github.com/Twigpine/node/issues/220)) ([16cc3b3](https://github.com/Twigpine/node/commit/16cc3b37e8268d048f3145ab16978dae297df5d4))
* **gl:** only report registered: false on 404 in whoami ([#220](https://github.com/Twigpine/node/issues/220)) ([3f41df5](https://github.com/Twigpine/node/commit/3f41df5868838544876473c2560c3d6be20e679c))
* **gl:** only report registered: false on 404 in whoami ([#220](https://github.com/Twigpine/node/issues/220)) ([b0e5cc0](https://github.com/Twigpine/node/commit/b0e5cc0ee0e91ebe35689bb1e073fa7e48ab37ee))
* **gl:** only report registered: false on 404 in whoami ([#220](https://github.com/Twigpine/node/issues/220)) ([12bc759](https://github.com/Twigpine/node/commit/12bc759ea6b20ab97c9dfeb4e00d7c6a6ca4fcfe))
* **gl:** only report registered: false on 404 in whoami ([#220](https://github.com/Twigpine/node/issues/220)) ([10e3492](https://github.com/Twigpine/node/commit/10e34928254205fafa8e96513a3df7899bfb10b1))
* **gl:** only report registered: false on 404 in whoami ([#220](https://github.com/Twigpine/node/issues/220)) ([c10f2ca](https://github.com/Twigpine/node/commit/c10f2ca255d63331f6acf3a29629e2a1c11ff355))
* **gl:** only report registered: false on 404 in whoami ([#220](https://github.com/Twigpine/node/issues/220)) ([3add535](https://github.com/Twigpine/node/commit/3add5356e36f0c2f89a0617fcb8018209bf722ff))
* **gl:** only report registered: false on 404 in whoami ([#220](https://github.com/Twigpine/node/issues/220)) ([fdd1103](https://github.com/Twigpine/node/commit/fdd11030dc55a68142441ecf05f0bf33a8d38695))
* **gl:** pass the mirror temp path to git as an OS string ([#434](https://github.com/Twigpine/node/issues/434)) ([df87b15](https://github.com/Twigpine/node/commit/df87b150fdb00e4b70e359996a41b2eebf7bb426))
* **gl:** pin secret-file modes at creation instead of chmod after ([#354](https://github.com/Twigpine/node/issues/354)) ([#557](https://github.com/Twigpine/node/issues/557)) ([a00d7d5](https://github.com/Twigpine/node/commit/a00d7d5c482f013ff103487793b445f636d3a1da))
* **gl:** read whoami error bodies through CappedBody.text ([bfc44f9](https://github.com/Twigpine/node/commit/bfc44f926d08c0bf774e2c05dd76b245871294f1))
* **gl:** read whoami error bodies through CappedBody.text ([4725146](https://github.com/Twigpine/node/commit/4725146db2c13cd3b8f998260d9df3a4b5f70c9e))
* **gl:** refuse signed requests to a plaintext remote ([#443](https://github.com/Twigpine/node/issues/443)) ([7315fec](https://github.com/Twigpine/node/commit/7315fec5c18765c336e54cf487951e8a647fd63a))
* **gl:** report quickstart registration failure when the node returns no UCAN ([#355](https://github.com/Twigpine/node/issues/355)) ([#556](https://github.com/Twigpine/node/issues/556)) ([10d5b98](https://github.com/Twigpine/node/commit/10d5b98b2bb2ac221b5407321290e4e681b206f1))
* **gl:** report why the node-DID comparison was skipped in cert show ([2d1cb00](https://github.com/Twigpine/node/commit/2d1cb008382a8763159bd3817701c7192eda4eee))
* **gl:** report why the node-DID comparison was skipped in cert show ([6b2c53b](https://github.com/Twigpine/node/commit/6b2c53bbb86bcb35a54ef2edd2078e8f208263a6))
* **gl:** require non-empty error message and use ephemeral port in whoami tests ([#220](https://github.com/Twigpine/node/issues/220)) ([a27a267](https://github.com/Twigpine/node/commit/a27a2678712cc512b316f143d8c053dbdf981a4b))
* **gl:** resolve webhook owner from caller identity, not node DID ([#568](https://github.com/Twigpine/node/issues/568)) ([f67688e](https://github.com/Twigpine/node/commit/f67688eae298ef7b9d07cfa16bbca3117240eb6f))
* **gl:** sanitize full transport error chain in whoami, remove raw error attachment ([#220](https://github.com/Twigpine/node/issues/220)) ([39ce655](https://github.com/Twigpine/node/commit/39ce655904f516094cbbef6f2ee585906ef77e05))
* **gl:** sign the visibility-gated client reads so a repo owner can read their own private repo ([#115](https://github.com/Twigpine/node/issues/115)) ([#392](https://github.com/Twigpine/node/issues/392)) ([2d1cb00](https://github.com/Twigpine/node/commit/2d1cb008382a8763159bd3817701c7192eda4eee))
* **gl:** status-check the client read/write surfaces so a node denial surfaces as an error, not a fake result ([#123](https://github.com/Twigpine/node/issues/123)) ([#186](https://github.com/Twigpine/node/issues/186)) ([6b2c53b](https://github.com/Twigpine/node/commit/6b2c53bbb86bcb35a54ef2edd2078e8f208263a6))
* **gl:** stop carrying request signatures to a host the node redirected us to ([de3f230](https://github.com/Twigpine/node/commit/de3f230940f21d88da48a972bddeb877420d2165))
* **icaptcha-client:** parse GITLAWB_ICAPTCHA_INSECURE as truthy only ([#227](https://github.com/Twigpine/node/issues/227)) ([#533](https://github.com/Twigpine/node/issues/533)) ([77ac103](https://github.com/Twigpine/node/commit/77ac1037cbf893bf0e2e861753cc4bc78cc9053a))
* **icaptcha:** return unsolved instead of blocking or overflowing ([#444](https://github.com/Twigpine/node/issues/444)) ([5479fd5](https://github.com/Twigpine/node/commit/5479fd59b848f13e7c0f0f1054b0d41cf50cbb73))
* **infra:** serialize the upgrade and write compose through a unique temp path ([888fab6](https://github.com/Twigpine/node/commit/888fab602828dc8b514cfa5fbb4d027a3a2db019))
* **install:** only install archives twigpine.com vouches for ([#607](https://github.com/Twigpine/node/issues/607)) ([28bd382](https://github.com/Twigpine/node/commit/28bd382eb37c5c4f42287fe930f219a25eb74617))
* **ipfs:** page the legacy CID scan instead of materializing every repo ([4985e38](https://github.com/Twigpine/node/commit/4985e38af2bd629fa81ec70aec63937ed9894b73))
* **node,infra,macos:** make the owner-push opt-out reach every launch path ([1f0d9ff](https://github.com/Twigpine/node/commit/1f0d9ff368c0169048aeec219de4114c2630dff6))
* **node:** ANS-104 codec and recovery policy types ([#26](https://github.com/Twigpine/node/issues/26) split 2/4) ([#524](https://github.com/Twigpine/node/issues/524)) ([2c341f7](https://github.com/Twigpine/node/commit/2c341f71ac66c0011a09ff5864e8734fd0348c09))
* **node:** authenticate gossip ref-update events before writing them ([#325](https://github.com/Twigpine/node/issues/325)) ([9bda2e1](https://github.com/Twigpine/node/commit/9bda2e103c9ae25a5a798343164b4fa02219735b))
* **node:** bind a peer row to its DID so only its keyholder can repoint it ([#273](https://github.com/Twigpine/node/issues/273)) ([8d38043](https://github.com/Twigpine/node/commit/8d38043a4ca7d0df3c9a4c4bdbb171d7adcdec4f))
* **node:** bound federated repository aggregation ([#546](https://github.com/Twigpine/node/issues/546)) ([0189990](https://github.com/Twigpine/node/commit/0189990ac9e72bed3c42bc589347eacec04be740))
* **node:** bound GraphQL query cost ([#552](https://github.com/Twigpine/node/issues/552)) ([c805e35](https://github.com/Twigpine/node/commit/c805e35f40873a120c81bf00d9ddb50da956fd97))
* **node:** bound Identify-derived Kademlia addresses ([#544](https://github.com/Twigpine/node/issues/544)) ([b33562f](https://github.com/Twigpine/node/commit/b33562f1a913cbc1b294f00577f4ab1f7ad67984))
* **node:** bound legacy readiness fallback ([5af14c2](https://github.com/Twigpine/node/commit/5af14c203d07fdd2d0b5689fcb12e189237dbbb2))
* **node:** bound peer failure tracking ([74f7554](https://github.com/Twigpine/node/commit/74f75548941712573d344aa058d162f40189b4df))
* **node:** bound replay of authenticated gossip ref-update events ([#334](https://github.com/Twigpine/node/issues/334)) ([206e082](https://github.com/Twigpine/node/commit/206e0827ad6beb051cbb0fb5ef459a63a102c454))
* **node:** bound the fruitless reads one sweep run will spend ([e4aaae8](https://github.com/Twigpine/node/commit/e4aaae8c5229355010ca710abf22c181210201c3))
* **node:** bound the legacy CID scan and let the caller carry its position ([22f4db9](https://github.com/Twigpine/node/commit/22f4db94b2fb3b3c7c43c5bd34608ea77ce5d197))
* **node:** bound the legacy scan's query by the remaining row budget ([21e6873](https://github.com/Twigpine/node/commit/21e687368336fd219d82308ee20b3d6bb018a3dc))
* **node:** bound the legacy-repair read by the pin batch deadline ([ea2219b](https://github.com/Twigpine/node/commit/ea2219b2cb635da61f120f65434db4c427494f6c))
* **node:** bound the pin loops' DB work by the batch deadline, both lanes ([9984e08](https://github.com/Twigpine/node/commit/9984e082121f3e8d25750dd54c0d60c85cef0ac7))
* **node:** bound the pre-walk CID resolve on its own short budget ([0d7711c](https://github.com/Twigpine/node/commit/0d7711c08917a70f982391249439485ddce382b0))
* **node:** bound the request body the signature middleware buffers before it verifies ([#262](https://github.com/Twigpine/node/issues/262)) ([288ad92](https://github.com/Twigpine/node/commit/288ad92fe83526a717fa1a6ac37b1f3cf1f97961))
* **node:** bring the Pinata pin path back into lockstep with the Kubo one ([4681f54](https://github.com/Twigpine/node/commit/4681f54327b58b6ebdd569a1cec17a3c2643ad13))
* **node:** budget provenance and fallback walks separately ([ae96ffa](https://github.com/Twigpine/node/commit/ae96ffa46706a6d088a412aa02dbf2f715ceaa37))
* **node:** canonicalize and 404-on-no-match in remove_label ([#344](https://github.com/Twigpine/node/issues/344)) ([#530](https://github.com/Twigpine/node/issues/530)) ([8c9e4ad](https://github.com/Twigpine/node/commit/8c9e4adc2d5ae3560c1bd3ba76c1d0ddb4de2af6))
* **node:** carry discovery onto the per-(oid, repo) incompleteness marker ([bd0bef1](https://github.com/Twigpine/node/commit/bd0bef1476f90e99d9a697e2520c32b954f3ba6f))
* **node:** charge discovery's probes against the per-run read budget ([bc20236](https://github.com/Twigpine/node/commit/bc202368e13202504fe77534273b508f7559a84a))
* **node:** clamp every admission-held DB await in the CID resolver ([bad82b3](https://github.com/Twigpine/node/commit/bad82b3cd9fa970ebf67817395bfbd98591879b1))
* **node:** close quarantine bypass on encrypted blobs, visibility routes, and sibling mutations ([#566](https://github.com/Twigpine/node/issues/566)) ([66fe646](https://github.com/Twigpine/node/commit/66fe6463200cce105eaee780c8e730b12598a630))
* **node:** close review findings on the owner-push default ([2f0174c](https://github.com/Twigpine/node/commit/2f0174cc041fb6e9eb3c904172b37b5b9a6c094b))
* **node:** close three host-class gaps in the public-URL gate ([#346](https://github.com/Twigpine/node/issues/346)) ([76ca04f](https://github.com/Twigpine/node/commit/76ca04f3552aa8c17305fca73fa1c3469a29903c))
* **node:** count a completed fetch once per fetch, not per stateless-RPC POST ([1c690c1](https://github.com/Twigpine/node/commit/1c690c125c16ad2ed38a5885d0e16b96789b715e))
* **node:** count fetch completion from the response outcome, not the request ([5a5d4e1](https://github.com/Twigpine/node/commit/5a5d4e1b43a5b37fcc57731ec504b221a58931f1))
* **node:** db_bounded returns Elapsed without polling when the deadline is spent ([#586](https://github.com/Twigpine/node/issues/586)) ([0226b88](https://github.com/Twigpine/node/commit/0226b88c78999091f875b2ef32a8eb21eb1f4ba1)), closes [#585](https://github.com/Twigpine/node/issues/585)
* **node:** drop withheld-subtree trees from the replication pin set ([#382](https://github.com/Twigpine/node/issues/382)) ([19a7ce2](https://github.com/Twigpine/node/commit/19a7ce2bbdad9dd96bdc35ed6230d14f772a5969))
* **node:** durable post-receive outbox for receive-pack ([#26](https://github.com/Twigpine/node/issues/26) split 1/4) ([#558](https://github.com/Twigpine/node/issues/558)) ([f68d0dd](https://github.com/Twigpine/node/commit/f68d0dd3ffac587561499f63102cfd08732b72c2))
* **node:** encrypt webhook HMAC secrets at rest and redact from Debug ([#575](https://github.com/Twigpine/node/issues/575)) ([4fc041a](https://github.com/Twigpine/node/commit/4fc041a3995965e199c5dc49d276717b40ab111a))
* **node:** enforce owner-only push by default ([cdbda19](https://github.com/Twigpine/node/commit/cdbda19c29db576d2ea37ae74578c899b4eb3bb9))
* **node:** Escape LIKE metacharacters in certificate prefix search ([eeafa1f](https://github.com/Twigpine/node/commit/eeafa1fa5350fb2d15ba30ac6cd6ad8247b4b7ec))
* **node:** Escape LIKE wildcards in certificate prefix search ([96d8123](https://github.com/Twigpine/node/commit/96d8123e0f84e85a7b0234ad84f5e603a5a303aa))
* **node:** fail pin_git_object when the add response carries no Hash ([#528](https://github.com/Twigpine/node/issues/528)) ([47c6e6c](https://github.com/Twigpine/node/commit/47c6e6ce2200dd196cb531bc6a6ed946cf587409))
* **node:** fence a repo publish on the write attempt that owns it ([#285](https://github.com/Twigpine/node/issues/285)) ([ed76adf](https://github.com/Twigpine/node/commit/ed76adfe29d793229fbc63eeb86d24cac5d23d13))
* **node:** gate /ipfs/pins and /arweave/anchors behind authentication ([#121](https://github.com/Twigpine/node/issues/121)) ([#543](https://github.com/Twigpine/node/issues/543)) ([d3845ce](https://github.com/Twigpine/node/commit/d3845ced69597b3e73e3c8cb5f452f6367897e5b))
* **node:** gate agent-task reads behind visibility rules ([#553](https://github.com/Twigpine/node/issues/553)) ([4cd0a6a](https://github.com/Twigpine/node/commit/4cd0a6a306b8e131a87b5629d7a986d0e84b873f))
* **node:** gate bounty mutations on repo read before status checks ([#529](https://github.com/Twigpine/node/issues/529)) ([8eedb93](https://github.com/Twigpine/node/commit/8eedb935c3525a91ac311e273c3f22d3b4eb4615))
* **node:** gate GET /ipfs/{cid} tree objects so a withheld subtree's structure can't leak ([#135](https://github.com/Twigpine/node/issues/135)) ([21f8cb6](https://github.com/Twigpine/node/commit/21f8cb61350b2355edd2b2ed527d9fb9c4305bd9))
* **node:** gate replica register/unregister on repo read visibility ([#445](https://github.com/Twigpine/node/issues/445)) ([0303222](https://github.com/Twigpine/node/commit/0303222eae486c6d519be1441d4b3b11115a05ab))
* **node:** gate two Unix-only tests so the crate compiles on Windows ([5a7a77b](https://github.com/Twigpine/node/commit/5a7a77b8dc1723cde44b0439327e517e23a048ab)), closes [#228](https://github.com/Twigpine/node/issues/228)
* **node:** give each discovery row its own slice of the pass budget ([22560b0](https://github.com/Twigpine/node/commit/22560b0872bd16dd66100681b1050faa677fc568))
* **node:** harden peer readiness state ([6bd8f41](https://github.com/Twigpine/node/commit/6bd8f4121235ec6c4b7062aadcf3a631f174510c))
* **node:** hold fork to the same repo-name rules as every other creation route ([#412](https://github.com/Twigpine/node/issues/412)) ([fc87586](https://github.com/Twigpine/node/commit/fc8758641147ca5f38561fc71b13b1e41a78a5ed))
* **node:** honor pre-assigned task assignee on claim ([#550](https://github.com/Twigpine/node/issues/550)) ([a4026e8](https://github.com/Twigpine/node/commit/a4026e84ffe82f48b41817c8ba687fbc1aac8f9b))
* **node:** implement reconciliation sweep as durability backstop ([#218](https://github.com/Twigpine/node/issues/218)) ([#551](https://github.com/Twigpine/node/issues/551)) ([a2262d9](https://github.com/Twigpine/node/commit/a2262d92b2029d7228e3bf8528aad4d7ed1865db))
* **node:** make a verified signature single-use on mutation routes ([#253](https://github.com/Twigpine/node/issues/253) phase 1) ([#261](https://github.com/Twigpine/node/issues/261)) ([adc7ba9](https://github.com/Twigpine/node/commit/adc7ba919fa834f0b500af0cbdfd94d3cb2069e2))
* **node:** make creation-route rate limit configurable; fix(gl): surface real errors on pr create failure ([#560](https://github.com/Twigpine/node/issues/560)) ([3c1ee27](https://github.com/Twigpine/node/commit/3c1ee27b60f7a9247f04c3144e8491a7c1f65f20))
* **node:** make metrics::init race-safe with Once ([c45ec96](https://github.com/Twigpine/node/commit/c45ec9605d55171f7b8f1b0b542478097ddf43a3))
* **node:** make the pin-source incompleteness marker per (object, repo) ([5575da4](https://github.com/Twigpine/node/commit/5575da4b65ff19da78a6b218da07f854706a811c))
* **node:** map ipfs/arweave DB outages to 503 via bare ? ([#251](https://github.com/Twigpine/node/issues/251)) ([0e2328b](https://github.com/Twigpine/node/commit/0e2328bd8044ce6e8923cc6bd42219068d3f6b9d))
* **node:** map ipfs/arweave DB outages to 503 via bare ? ([#251](https://github.com/Twigpine/node/issues/251)) ([c29a91a](https://github.com/Twigpine/node/commit/c29a91af6b7eb444e202f4724e3f677d2ef25466))
* **node:** mint a continuation when a ceiling stops the /ipfs scan mid-page ([69cfbd4](https://github.com/Twigpine/node/commit/69cfbd4b3ccde243ff669392820f0fce86381663))
* **node:** never hand back a continuation that made no progress ([76f6300](https://github.com/Twigpine/node/commit/76f630008f0088c952755b643126affdf962d12b))
* **node:** opaque AppError::Internal and AppError::Db HTTP bodies ([#226](https://github.com/Twigpine/node/issues/226)) ([241b366](https://github.com/Twigpine/node/commit/241b36633bca7e0ead33bf670b7c1531c3bd9ab5))
* **node:** opaque AppError::Internal and AppError::Db HTTP bodies ([#226](https://github.com/Twigpine/node/issues/226)) ([d192028](https://github.com/Twigpine/node/commit/d192028ee1487a3638c545d6a39e58a4575df1f1))
* **node:** opaque GraphQL DB error messages ([#250](https://github.com/Twigpine/node/issues/250)) ([c10ccf1](https://github.com/Twigpine/node/commit/c10ccf1f059eae18fcb0b7058a35bb134838b790))
* **node:** order the CID candidate list so it cannot depend on heap order ([366b599](https://github.com/Twigpine/node/commit/366b59933112b345113501a65f0f30e76518ff61))
* **node:** owner-gate create_task repo_id against hosted repos ([#541](https://github.com/Twigpine/node/issues/541)) ([bac49f1](https://github.com/Twigpine/node/commit/bac49f150a2b99d7b14fc9d53e231b7e743a753c))
* **node:** persist the libp2p identity instead of deriving it from the node DID ([#324](https://github.com/Twigpine/node/issues/324)) ([c301a68](https://github.com/Twigpine/node/commit/c301a681619e890a081c385d7cbab5b8a8d4efbb))
* **node:** pin no-redirect and bound the body read on the iCaptcha public-key fetch ([#574](https://github.com/Twigpine/node/issues/574)) ([d15f194](https://github.com/Twigpine/node/commit/d15f194f7f69f80a7451a157df1a3d18a435c09e))
* **node:** port discovery's candidate load onto the paged repo query ([4c665fb](https://github.com/Twigpine/node/commit/4c665fbca8641f7dfe6770d1ee5384a0af3d215c))
* **node:** preserve legacy peer compatibility ([547f9ae](https://github.com/Twigpine/node/commit/547f9aed10706bc617d0e1e2e5346cf52d19a901))
* **node:** reconcile public-read messaging with per-repo enforcement ([#439](https://github.com/Twigpine/node/issues/439)) ([0366f18](https://github.com/Twigpine/node/commit/0366f18458dd996ea18057ce60abf88673e16ed4))
* **node:** record a discovered source and its marker in one commit ([9babb5e](https://github.com/Twigpine/node/commit/9babb5ece053608c522f49b4528de23d5b61b749))
* **node:** reject revision syntax in issue ids and drop service passthrough ([#521](https://github.com/Twigpine/node/issues/521)) ([421f03a](https://github.com/Twigpine/node/commit/421f03ac46592c57bc0df5a8fa79061c74d32fe6))
* **node:** repair source-less legacy pins by bounded additive discovery ([d88c0c7](https://github.com/Twigpine/node/commit/d88c0c726c8630e104e0161366d1815d69e96428))
* **node:** require Content-Digest on a signed request ([#306](https://github.com/Twigpine/node/issues/306)) ([189aad9](https://github.com/Twigpine/node/commit/189aad96e5c831f94cef654048d2d9797a5f574d))
* **node:** resolve issue ids from git refnames, not request input ([#526](https://github.com/Twigpine/node/issues/526)) ([3063719](https://github.com/Twigpine/node/commit/30637193a626da800984363b6192fc50131b9741))
* **node:** resume the /ipfs scan per candidate so a starved one is not skipped ([d0635d9](https://github.com/Twigpine/node/commit/d0635d95b7d601490474419c6bdb99b0ce402e71))
* **node:** rewind the pin repair sweep cursor on every completed walk ([1b44b12](https://github.com/Twigpine/node/commit/1b44b12b468c265f946390a57cd815d67d205166))
* **node:** rotate discovery candidates across traversals ([4fdfa1c](https://github.com/Twigpine/node/commit/4fdfa1cedb3dcb6d7d6cc4004e7277a9fa95de94))
* **node:** scope bounty aggregates to anonymously-listable repos ([#477](https://github.com/Twigpine/node/issues/477)) ([#527](https://github.com/Twigpine/node/issues/527)) ([317a155](https://github.com/Twigpine/node/commit/317a1550c2810932118429b9987ea437a1465cf5))
* **node:** scope the refs listing by the canonical repo slug ([#388](https://github.com/Twigpine/node/issues/388)) ([131bb95](https://github.com/Twigpine/node/commit/131bb95c686698d0f6a90dabd3976509df86b595))
* **node:** size the ipfs work floor for provenance walks plus one full search ([dc5daa1](https://github.com/Twigpine/node/commit/dc5daa14b4d0816d8a14fabdf057259c1d177a46))
* **node:** split absent ref from unreadable object in issue reads ([#437](https://github.com/Twigpine/node/issues/437)) ([e3ab058](https://github.com/Twigpine/node/commit/e3ab058b62ae6c50c425e3b1fc7df02fa79db1c4))
* **node:** stop reporting a Kubo pin whose DB record never landed ([f839fb9](https://github.com/Twigpine/node/commit/f839fb924653f1b012c2b34d51260ea3faba7f62))
* **node:** stop the /ipfs size probe reporting a fault as a missing object ([ed6355e](https://github.com/Twigpine/node/commit/ed6355ed2c42bed09dec35d46904805e97de806c))
* **node:** use readiness for peer liveness ([225644a](https://github.com/Twigpine/node/commit/225644a3ea0302ae91959016928df1040ddd9cb5))
* **node:** use readiness for peer liveness ([1a841a9](https://github.com/Twigpine/node/commit/1a841a99e2d40129a33f1898d3ce28d05eb04632))
* **node:** validate git branch refs to close option injection ([#379](https://github.com/Twigpine/node/issues/379)) ([6233bd9](https://github.com/Twigpine/node/commit/6233bd9d850b60fdd2fb05afaa3d996d9f37f59d))
* **node:** validate ref-update SHAs are hex, not just length 40 ([#433](https://github.com/Twigpine/node/issues/433)) ([911be4d](https://github.com/Twigpine/node/commit/911be4d9fef309e56117440d21e5dad7718be666))
* **node:** version ref_certificates for forward compat ([#26](https://github.com/Twigpine/node/issues/26) split 3/4) ([#548](https://github.com/Twigpine/node/issues/548)) ([38bab41](https://github.com/Twigpine/node/commit/38bab4191baa5e8778f3412dc1f013d1f654bb15))
* **release:** bump icaptcha-client with the rest of the workspace ([6668525](https://github.com/Twigpine/node/commit/6668525f41936ed2e1f8a1334b0dd17eaea866f0))
* **repo_store:** use SHA-256 for stable advisory-lock key ([#210](https://github.com/Twigpine/node/issues/210)) ([c380f9c](https://github.com/Twigpine/node/commit/c380f9cee5139a2cab6fc52000d43844b86bb143))
* **repo_store:** use SHA-256 for stable advisory-lock key ([#210](https://github.com/Twigpine/node/issues/210)) ([89e10d0](https://github.com/Twigpine/node/commit/89e10d0ff12dcccae3bd4490548d906f77d76636))
* **review:** assert the read-timeout postcondition and drop the socket clone ([4d9bd5a](https://github.com/Twigpine/node/commit/4d9bd5a18a0692baa67f94aac8e8663d8e69bdac))
* **review:** bound the probe's channel waits and stop overstating the handshake ([d4e5ecf](https://github.com/Twigpine/node/commit/d4e5ecf299afaabf05eee22db462b9314b5a6998))
* **review:** bound token key, rule bytes, and the discovery load ([e6cfb58](https://github.com/Twigpine/node/commit/e6cfb588c2a1600d59f2af88471d248a99532f03))
* **review:** keep the resume token on every terminal that still holds one ([8c39cfd](https://github.com/Twigpine/node/commit/8c39cfdcb347ca824cbec7d6b56720df9517a472))
* **review:** make the coupled sites findable and pin two more properties ([a7e8e35](https://github.com/Twigpine/node/commit/a7e8e35030cae4e1126cda6c161bc516e3b8ffff))
* **review:** make the LIKE escape independent of the SQL parser mode ([1d3987b](https://github.com/Twigpine/node/commit/1d3987bba6619a64a2cef15023224cbaa6cc8d1b)), closes [#319](https://github.com/Twigpine/node/issues/319)
* **review:** mint a continuation at every ceiling and widen the token ([342dd48](https://github.com/Twigpine/node/commit/342dd48d2426a8870423cd537781b52d03e8f175))
* **test:** match SHA-256 advisory-lock key in receive-pack deadline test ([c68e1b0](https://github.com/Twigpine/node/commit/c68e1b07f8db752cff786bdc9c226b49889a40b1))
* warn or error instead of returning silent empty results ([#438](https://github.com/Twigpine/node/issues/438)) ([4a1b8fe](https://github.com/Twigpine/node/commit/4a1b8fe1e78df22dc9fa76a6509c45413799b177))
* **whoami:** update registered status handling on 404 response ([75b0df8](https://github.com/Twigpine/node/commit/75b0df8f1c7bda6a02444ce17e11088b839a51b6))

## [0.7.1](https://github.com/Twigpine/node/compare/v0.7.0...v0.7.1) (2026-08-03)


### Bug Fixes

* **ci:** make the docker dependency cache work and unbreak Dockerfile.bins ([99b2b9a](https://github.com/Twigpine/node/commit/99b2b9a16662761a3959a2941798e6823621bda5))
* **ci:** make the docker dependency cache work and unbreak Dockerfile.bins ([a49e04d](https://github.com/Twigpine/node/commit/a49e04ddcd23f3b666421486ae60c3c4329e2242)), closes [#265](https://github.com/Twigpine/node/issues/265) [#266](https://github.com/Twigpine/node/issues/266)
* **db:** pin profile DID matching with lone non-key fixture and boundary matrix ([b4016dc](https://github.com/Twigpine/node/commit/b4016dce9d1fe450603173f9d92bd880127620fa)), closes [#298](https://github.com/Twigpine/node/issues/298)
* **node:** add a shared owner/name slug validator ([#272](https://github.com/Twigpine/node/issues/272)) ([51d82de](https://github.com/Twigpine/node/commit/51d82ded57a776d9c7e2fe65895efdbf9e227dc8))
* **node:** bound the slug owner by NAME_MAX, not the DID limit ([#272](https://github.com/Twigpine/node/issues/272)) ([27b0495](https://github.com/Twigpine/node/commit/27b0495a6f7edeecddbe62b0f075a7e3b1ef5053))
* **node:** fail a sync row terminally when a non-directory holds the owner path ([2e664b7](https://github.com/Twigpine/node/commit/2e664b7885036ee72ce175af95bb567b18222583))
* **node:** make a stalled sync queue visible, and fix two test claims ([9aa4c17](https://github.com/Twigpine/node/commit/9aa4c17aefd1885d134b1334b54551366cdd8ef0))
* **node:** move the attempted_at migration to v17, clear of two open branches ([fbc5868](https://github.com/Twigpine/node/commit/fbc5868bd16946ea184dad26abcdb0e89d68e99a))
* **node:** prove the mirror path is inside repos_dir before running git ([#272](https://github.com/Twigpine/node/issues/272)) ([3ca9473](https://github.com/Twigpine/node/commit/3ca94739ed7b90e4c265a0947025dc3b50e7583b))
* **node:** reject a malformed slug at the notify boundary ([#272](https://github.com/Twigpine/node/issues/272)) ([c587a40](https://github.com/Twigpine/node/commit/c587a40a508acea9f74c3468d42ff037397c75d0))
* **node:** reset a peer's reachability gate when an announce changes its http_url ([#270](https://github.com/Twigpine/node/issues/270)) ([1964f88](https://github.com/Twigpine/node/commit/1964f88378fe6942ffca5836de3a092b5b8f67b4))
* **node:** reset a peer's reachability gate when an announce changes its http_url ([#270](https://github.com/Twigpine/node/issues/270)) ([e2560ee](https://github.com/Twigpine/node/commit/e2560ee46c28e4e966d87867a86dc4bad4ca7a3a))
* **node:** stamp every dequeued sync row so a stuck one yields the batch ([6e64d0d](https://github.com/Twigpine/node/commit/6e64d0d0a7fdd38ef3a56820c1808dd7c9bbd658))
* **node:** stop a peer-supplied repo slug from escaping repos_dir ([#272](https://github.com/Twigpine/node/issues/272)) ([c70b1df](https://github.com/Twigpine/node/commit/c70b1df42d5c3f70ec4c272886c85fcc16ed92d1))
* **node:** validate the queued slug before the worker derives a path ([#272](https://github.com/Twigpine/node/issues/272)) ([9f00e24](https://github.com/Twigpine/node/commit/9f00e24aec217e4b8256dd437cff4741b1478b96))
* **review:** correct two comment claims and guard two more wrong shapes ([#270](https://github.com/Twigpine/node/issues/270)) ([811ad50](https://github.com/Twigpine/node/commit/811ad504bc268c8e9cddac93822adcd00bfe9ff8))
* **review:** stop the dequeue overclaiming, and pin the starvation premise ([457be11](https://github.com/Twigpine/node/commit/457be11d728a2a34775cf96be2bc5af9a58cb250))
* strict DID matching in get_profile ([acb4714](https://github.com/Twigpine/node/commit/acb47145beec8ce7b20b7a2479f7a55ed68e2a89))
* strict DID matching in get_profile ([13b565b](https://github.com/Twigpine/node/commit/13b565bcac09f075a7fd555a6e9acdd27de6c7bb))
* target stored did on profile update aliases ([9836c3a](https://github.com/Twigpine/node/commit/9836c3a21bc96a2ce95cb1fd12bd84b22142787d))

## [0.7.0](https://github.com/Twigpine/node/compare/v0.6.0...v0.7.0) (2026-07-22)


### Features

* **gl:** actually verify certificate signatures in gl cert show ([b0a2ed8](https://github.com/Twigpine/node/commit/b0a2ed830821b5a77b0dafdcf5ce4b1ad904ec25))
* **gl:** doctor warns when a shell alias shadows the gl binary ([0765c42](https://github.com/Twigpine/node/commit/0765c42feff47b29054b9a277881a7cd5bfd9135))


### Bug Fixes

* **gl:** address review findings — non-fatal DID check, exact-host loopback, detached HEAD, multi-URL remotes, command-aware unalias ([3fa38dc](https://github.com/Twigpine/node/commit/3fa38dce4e435ef017f607d355266c2892161f8d))
* **gl:** anchor cert --verify to a trusted issuer; pin canonical payload form ([c681af7](https://github.com/Twigpine/node/commit/c681af70dba3a76b11795d324f2ca0fecf7e42fd))
* **gl:** detect gitlawb remotes beyond origin in gl status ([2d88937](https://github.com/Twigpine/node/commit/2d88937fbabf21013f28debb4d4f93270a4bb8cd))
* **gl:** doctor treats a reachable local node as configuration, not failure ([94c61f7](https://github.com/Twigpine/node/commit/94c61f79421fa26ecc1bdf7c255e0c48e66a2048))
* **gl:** make gl init's push guidance match the repo's actual state ([cb42a48](https://github.com/Twigpine/node/commit/cb42a4830d0d070165e2212f316d009ec716dbee))
* warn about the oh-my-zsh gl alias at install time ([e3df51d](https://github.com/Twigpine/node/commit/e3df51d76c0275fde33954ff0af0aab95fd0cb7d))

## [0.6.0](https://github.com/Twigpine/node/compare/v0.5.1...v0.6.0) (2026-07-22)


### Features

* **icaptcha-client:** solve the iCaptcha proof-of-work on answer ([#181](https://github.com/Twigpine/node/issues/181)) ([c98b503](https://github.com/Twigpine/node/commit/c98b503f90cade54ce9c588bd2373a4e3486f2fc))


### Bug Fixes

* **core:** honor wildcard capabilities in Ucan::can, matching is_attenuated_by ([#200](https://github.com/Twigpine/node/issues/200)) ([b6877a6](https://github.com/Twigpine/node/commit/b6877a65981dbf41c4a7838971eb5c826c7fcaf2))
* **gl:** point doctor's version check at Gitlawb/node, not the frozen Gitlawb/releases repo ([#198](https://github.com/Twigpine/node/issues/198)) ([98d728c](https://github.com/Twigpine/node/commit/98d728c325f68f0ee4a62e473dc484b7dd627504))
* **node:** carry full owner DID on ref-update wire event ([#144](https://github.com/Twigpine/node/issues/144)) ([#145](https://github.com/Twigpine/node/issues/145)) ([69a62e5](https://github.com/Twigpine/node/commit/69a62e51c2d2f090f9cae88f4d8ce3b9017b7149))
* **node:** gate /hooks and sibling read surfaces leaking private repo metadata ([#94](https://github.com/Twigpine/node/issues/94)) ([#113](https://github.com/Twigpine/node/issues/113)) ([ee8d7c0](https://github.com/Twigpine/node/commit/ee8d7c03b26a0b678cc90b8801aa340fe81da700))
* strip Cf bidi/format controls in terminal-bound error sanitizers ([#183](https://github.com/Twigpine/node/issues/183)) ([#188](https://github.com/Twigpine/node/issues/188)) ([b07d41e](https://github.com/Twigpine/node/commit/b07d41ea97569d79d3f545ae5d43c373cd6f0f33))

## [0.5.1](https://github.com/Twigpine/node/compare/v0.5.0...v0.5.1) (2026-07-10)


### Bug Fixes

* **bounties:** add tests for claim_bounty repo-read gate ([#160](https://github.com/Twigpine/node/issues/160)) ([#169](https://github.com/Twigpine/node/issues/169)) ([6bafaa6](https://github.com/Twigpine/node/commit/6bafaa6dc5f05c0dcd61c708397afddbcf8c2e3f))
* **deps:** bump crossbeam-epoch to 0.9.20 for RUSTSEC-2026-0204 ([#162](https://github.com/Twigpine/node/issues/162)) ([#163](https://github.com/Twigpine/node/issues/163)) ([67ad2b8](https://github.com/Twigpine/node/commit/67ad2b876c8d9a336219d1016968de7a88fc4e75))
* **node,git:** bound a hung served git with a total-duration timeout ([#62](https://github.com/Twigpine/node/issues/62)) ([#165](https://github.com/Twigpine/node/issues/165)) ([cd67718](https://github.com/Twigpine/node/commit/cd67718f49ec38726a40f6bcf36f539ccdb42969))
* **node:** bound list_ref_certificates with LIMIT and add upsert to prevent unbounded growth ([#147](https://github.com/Twigpine/node/issues/147)) ([#149](https://github.com/Twigpine/node/issues/149)) ([6b5e5bc](https://github.com/Twigpine/node/commit/6b5e5bc7aee00a2d03295d3620df1ee4d8c024a2))
* **node:** gate POST /api/v1/sync/trigger and rate-limit the peer-sync routes ([#82](https://github.com/Twigpine/node/issues/82)) ([#161](https://github.com/Twigpine/node/issues/161)) ([d00d89a](https://github.com/Twigpine/node/commit/d00d89ae5be992d1f63e95b714ae1bd3735e8457))
* **node:** rate-limit repo/agent creation per client IP to stop DID-farm spam floods ([#180](https://github.com/Twigpine/node/issues/180)) ([dfcaa22](https://github.com/Twigpine/node/commit/dfcaa22b23ec91be4c75926956aa994ca89de8d5))
* **release:** build aarch64-musl natively on arm64 runners, replace retired macos-13 ([#155](https://github.com/Twigpine/node/issues/155)) ([6cff528](https://github.com/Twigpine/node/commit/6cff5286b436fdee44ad881999e2a5f4bdba18f9))
* **visibility:** gate repo-scoped read surfaces on visibility ([#120](https://github.com/Twigpine/node/issues/120)) ([#157](https://github.com/Twigpine/node/issues/157)) ([26bc3f6](https://github.com/Twigpine/node/commit/26bc3f69870aa77e43c0d92115a5aa59555b7d88))

## [0.5.0](https://github.com/Twigpine/node/compare/v0.4.0...v0.5.0) (2026-07-05)


### Features

* **gl:** sanctioned iCaptcha client flow + secure git lifecycle ([#138](https://github.com/Twigpine/node/issues/138)) ([06388ec](https://github.com/Twigpine/node/commit/06388ec26aa29d356ae311276fdb91be054e9ecc))


### Bug Fixes

* **gl:** sign the CLI's /ipfs/pins reads under the [#134](https://github.com/Twigpine/node/issues/134) auth gate ([#146](https://github.com/Twigpine/node/issues/146)) ([20d6848](https://github.com/Twigpine/node/commit/20d6848846b3a988d604208833167a528b7d8820))
* **node,git-remote:** gate receive-pack advertisement, sign client fetch/push ([#119](https://github.com/Twigpine/node/issues/119)) ([6f36fc0](https://github.com/Twigpine/node/commit/6f36fc07b8e10a650c5948b269feac1cb25cae2a))
* **node,gossip:** route gossip HTTP through the no-redirect client ([#93](https://github.com/Twigpine/node/issues/93)) ([#140](https://github.com/Twigpine/node/issues/140)) ([563c456](https://github.com/Twigpine/node/commit/563c456803bf3e958d63869db424b3940472bc3d))
* **node:** close two spam-vector root causes (trust upsert + ungated push) ([#152](https://github.com/Twigpine/node/issues/152)) ([2df6ff9](https://github.com/Twigpine/node/commit/2df6ff9d30de62f754fa41473e85db316021718e))
* **node:** gate GET /ipfs/{cid} on reachable allowed-set, not deny-set ([#126](https://github.com/Twigpine/node/issues/126)) ([#133](https://github.com/Twigpine/node/issues/133)) ([466a550](https://github.com/Twigpine/node/commit/466a550915edd711856ef32035f9f474e2577c4f))
* **node:** gate the ref-updates feeds on read visibility ([#112](https://github.com/Twigpine/node/issues/112), [#114](https://github.com/Twigpine/node/issues/114)) ([#143](https://github.com/Twigpine/node/issues/143)) ([4891db3](https://github.com/Twigpine/node/commit/4891db38892663326ee0c1417a2db931988be4b5))
* **node:** prefer canonical repo row over mirror row in get_repo ([#124](https://github.com/Twigpine/node/issues/124)) ([#141](https://github.com/Twigpine/node/issues/141)) ([6c95592](https://github.com/Twigpine/node/commit/6c95592d188222ac3446dc23ef8d9befbf82ad6f))
* **remote:** include HTTP error response body ([#137](https://github.com/Twigpine/node/issues/137)) ([09a0cb2](https://github.com/Twigpine/node/commit/09a0cb23b9f284ccbd69aca6958b70671f3bfb46))
* **repos:** log the cause when repo create fails ([#103](https://github.com/Twigpine/node/issues/103)) ([2620e97](https://github.com/Twigpine/node/commit/2620e973e3cd4835ed42ddd4adcd8183b5b3080e))

## [0.4.0](https://github.com/Twigpine/node/compare/v0.3.9...v0.4.0) (2026-06-30)


### Features

* agent profiles (display name, bio, avatar, social links) ([#23](https://github.com/Twigpine/node/issues/23)) ([09a3397](https://github.com/Twigpine/node/commit/09a339745eca40a2567d911e947e3fc7426fc621))
* **db:** versioned schema migrations with idempotent backfill ([#21](https://github.com/Twigpine/node/issues/21)) ([927e4d0](https://github.com/Twigpine/node/commit/927e4d0cfb4ea11dca6930780939afaa067797ba))
* encrypted replication for private subtrees (B1/B2/B3) for [#18](https://github.com/Twigpine/node/issues/18) ([#36](https://github.com/Twigpine/node/issues/36)) ([5ff7af8](https://github.com/Twigpine/node/commit/5ff7af84fa21fab53a12dfa04a0e7fb7e7d672e6))
* **git-remote-gitlawb:** add --version and --help flags ([#30](https://github.com/Twigpine/node/issues/30)) ([3a401eb](https://github.com/Twigpine/node/commit/3a401eb0792f9c5f5a10de6c16861655ab3836e0))
* **gitlawb-attest:** External Attestation v1 for ref-update certs ([#20](https://github.com/Twigpine/node/issues/20)) ([924bccd](https://github.com/Twigpine/node/commit/924bccd8e53e9be2dc9d6d4e4f1376952d6462bb))
* **node:** blind recipient identities at rest and gate B1 by repo readability ([#40](https://github.com/Twigpine/node/issues/40)) ([abdc775](https://github.com/Twigpine/node/commit/abdc7757708d2bbb2bfda99bb65d50756142a42e))
* **node:** enforce per-route authorization across the REST and GraphQL surface ([#87](https://github.com/Twigpine/node/issues/87)) ([2202b00](https://github.com/Twigpine/node/commit/2202b0097fab6976ab366a2cdc385f1146a72f86))
* **node:** graceful shutdown + Prometheus metrics endpoint ([#22](https://github.com/Twigpine/node/issues/22)) ([2ce4da9](https://github.com/Twigpine/node/commit/2ce4da9cc5a4791e8ae5a1cd90270b67f60d9ec3))
* **node:** iCaptcha proof-of-intelligence gate on create_repo + register ([#108](https://github.com/Twigpine/node/issues/108)) ([adc20f9](https://github.com/Twigpine/node/commit/adc20f9effad7b42fab55002875d209c4ed79518))
* **node:** iCaptcha-aware repo propagation gate with quarantine ([#125](https://github.com/Twigpine/node/issues/125)) ([8b9ceec](https://github.com/Twigpine/node/commit/8b9ceec25ef338965d1db72d39a7f2adb5300cc9))
* **node:** owner-only push enforcement behind GITLAWB_ENFORCE_OWNER_PUSH ([#31](https://github.com/Twigpine/node/issues/31)) ([#68](https://github.com/Twigpine/node/issues/68)) ([0a15e76](https://github.com/Twigpine/node/commit/0a15e763d2ab46737a3831715facbe51045b33ba))
* **node:** peer partial-mirrors for repos with private subtrees ([#35](https://github.com/Twigpine/node/issues/35)) ([e365a57](https://github.com/Twigpine/node/commit/e365a57b51c167abf06e87bfeb0565c80ed1b849))
* **node:** pin the per-push object delta instead of re-enumerating the whole repo ([#90](https://github.com/Twigpine/node/issues/90)) ([1af4fdf](https://github.com/Twigpine/node/commit/1af4fdf485c7084cd160551b757b1ad1eed65cc6))
* **node:** replication enforcement (Phase 2) for [#18](https://github.com/Twigpine/node/issues/18) ([#34](https://github.com/Twigpine/node/issues/34)) ([8680d0f](https://github.com/Twigpine/node/commit/8680d0f9d6600bba1a52d15624f8a2802a169511))
* **node:** signature-gated agent self-deregister ([#29](https://github.com/Twigpine/node/issues/29)) ([#63](https://github.com/Twigpine/node/issues/63)) ([ff492b4](https://github.com/Twigpine/node/commit/ff492b452126f5568dac4286a7249f0cadb8b380))
* **node:** subtree content withholding (Phase 3) for [#18](https://github.com/Twigpine/node/issues/18) ([#28](https://github.com/Twigpine/node/issues/28)) ([61b3830](https://github.com/Twigpine/node/commit/61b383019fd895a1a6adfad934ad6c626e0f095e))
* path-scoped repository visibility (Phase 1) for [#18](https://github.com/Twigpine/node/issues/18) ([#25](https://github.com/Twigpine/node/issues/25)) ([6abaf1d](https://github.com/Twigpine/node/commit/6abaf1d7ed8fc55c6547568ae7247131311bde98))
* per-DID rate limiting on creation endpoints (10/hour) ([#13](https://github.com/Twigpine/node/issues/13)) ([b12c6bc](https://github.com/Twigpine/node/commit/b12c6bc3283c2647224a62fb520a3cb7acf4a747))
* **sync:** auto-register as replica with origin after successful mirror ([#56](https://github.com/Twigpine/node/issues/56)) ([c03c9af](https://github.com/Twigpine/node/commit/c03c9af8fadafe262a2bf3cf25e19edf7160d376))


### Bug Fixes

* **api:** blob endpoint returns 400/404 instead of 500 on bad paths ([#37](https://github.com/Twigpine/node/issues/37)) ([b61a1bd](https://github.com/Twigpine/node/commit/b61a1bd46ffe78b39c0967e97b0ad349eba0b046))
* **core:** route seed access through the zeroizing wrapper ([#41](https://github.com/Twigpine/node/issues/41)) ([#64](https://github.com/Twigpine/node/issues/64)) ([c9f43b0](https://github.com/Twigpine/node/commit/c9f43b010576edb3c92a3be3d935cad232250344))
* **core:** zeroize the derived X25519 secret ([#65](https://github.com/Twigpine/node/issues/65)) ([#91](https://github.com/Twigpine/node/issues/91)) ([2f6611a](https://github.com/Twigpine/node/commit/2f6611a30fbb66cef9991cf4c6e507548acc5038))
* **gl:** paginate gl-clone Arweave recovery and make /encrypted-blobs parsing schema-strict ([#49](https://github.com/Twigpine/node/issues/49)) ([#70](https://github.com/Twigpine/node/issues/70)) ([2153b0b](https://github.com/Twigpine/node/commit/2153b0b7a67a48c29a33cd70b80cfbb69760805d))
* **infra:** drop fly idle_timeout 600 -&gt; 120 ([#38](https://github.com/Twigpine/node/issues/38)) ([a2217bf](https://github.com/Twigpine/node/commit/a2217bff27ff3d6cae02bd8a12f8a0af7ce2b0a1))
* **node:** anchor the real old_sha and issue a per-ref certificate ([#72](https://github.com/Twigpine/node/issues/72)) ([6809201](https://github.com/Twigpine/node/commit/6809201daa223d6f833be6e95876a7b4e1f2b0b5))
* **node:** close under-withholding via full ref scope and full-history classification ([#42](https://github.com/Twigpine/node/issues/42)) ([#84](https://github.com/Twigpine/node/issues/84)) ([3e1e904](https://github.com/Twigpine/node/commit/3e1e9045e4e3aa5ea0aee69767ceb01637920d2a))
* **node:** dedupe mirror and canonical repo rows on list surfaces ([#6](https://github.com/Twigpine/node/issues/6)) ([#73](https://github.com/Twigpine/node/issues/73)) ([3e8e333](https://github.com/Twigpine/node/commit/3e8e333aa03d7a2fe455d5d83f23089d58feb8c9))
* **node:** enforce path-scoped visibility on the REST read API ([#52](https://github.com/Twigpine/node/issues/52)) ([e37ea7f](https://github.com/Twigpine/node/commit/e37ea7fec6d5a3171b526c84f884670bbbd258fb))
* **node:** fail closed when a recipient DID can't be resolved ([#47](https://github.com/Twigpine/node/issues/47)) ([#67](https://github.com/Twigpine/node/issues/67)) ([abc9ad0](https://github.com/Twigpine/node/commit/abc9ad03acb48e608234650a25049622673fa53a))
* **node:** gate fork_repo on per-caller path-scoped visibility ([#98](https://github.com/Twigpine/node/issues/98)) ([#109](https://github.com/Twigpine/node/issues/109)) ([6ae316c](https://github.com/Twigpine/node/commit/6ae316cc88521747cbacb2a612b9433897d2e490))
* **node:** gate GET /ipfs/{cid} on per-caller path-scoped visibility ([#110](https://github.com/Twigpine/node/issues/110)) ([#128](https://github.com/Twigpine/node/issues/128)) ([174f25a](https://github.com/Twigpine/node/commit/174f25a206380b26796b8782e1bd860b0a409fc9))
* **node:** gate repo-listing and stats surfaces on visibility ([#97](https://github.com/Twigpine/node/issues/97), [#99](https://github.com/Twigpine/node/issues/99), [#101](https://github.com/Twigpine/node/issues/101), [#104](https://github.com/Twigpine/node/issues/104)) ([#111](https://github.com/Twigpine/node/issues/111)) ([828dd27](https://github.com/Twigpine/node/commit/828dd279a286f58bbb3c73627b2a1e23778b25cf))
* **node:** make Tigris repo hydration resilient to corrupt archives & failed writes ([#54](https://github.com/Twigpine/node/issues/54)) ([7a99d0f](https://github.com/Twigpine/node/commit/7a99d0f27cfa869e9f8a803f16cff30191745a51))
* **node:** preserve promisor mirror mode on unknown withheld-paths lookup ([#48](https://github.com/Twigpine/node/issues/48)) ([#69](https://github.com/Twigpine/node/issues/69)) ([96fcfdb](https://github.com/Twigpine/node/commit/96fcfdb1ca6d4cd27226670068702c9f177e283a))
* **node:** reap leaked git child processes ([#53](https://github.com/Twigpine/node/issues/53)) ([#61](https://github.com/Twigpine/node/issues/61)) ([803d83e](https://github.com/Twigpine/node/commit/803d83efdbcfa9d98affac1c5aaf8aacc511ae64))
* **node:** reject malformed path globs with non-trailing or empty-segment wildcards ([#74](https://github.com/Twigpine/node/issues/74)) ([#75](https://github.com/Twigpine/node/issues/75)) ([3d880cd](https://github.com/Twigpine/node/commit/3d880cd56fed10e4c5ae787b52ce411384950f5e))
* **node:** skip withheld-walk when no path-scoped rule can withhold ([#60](https://github.com/Twigpine/node/issues/60)) ([338ff83](https://github.com/Twigpine/node/commit/338ff83584f2ab960be7e42ecec64191f5aaeb95))
* **release:** give crates explicit versions for release-please ([#129](https://github.com/Twigpine/node/issues/129)) ([788a868](https://github.com/Twigpine/node/commit/788a8686c1deafe03573703d72eb927cde81f54d))
* **release:** use simple release-type + generic Cargo.toml updaters ([#130](https://github.com/Twigpine/node/issues/130)) ([12bfb1b](https://github.com/Twigpine/node/commit/12bfb1b3c86b38f0b22d488cd6e85dfd96e0c37f))
* **security:** gate webhook creation through the public-host validator ([#81](https://github.com/Twigpine/node/issues/81)) ([#92](https://github.com/Twigpine/node/issues/92)) ([f28fa02](https://github.com/Twigpine/node/commit/f28fa02236bd65c6a4fb690131ab14640cc53a12))
* **security:** reject non-public peer URLs + prune poisoned peers ([#78](https://github.com/Twigpine/node/issues/78)) ([a8cc33a](https://github.com/Twigpine/node/commit/a8cc33a185f2649d3fe100ec271ee5739a55eba7))
