# Release checksums

The SHA256 checksum of every file attached to a [release](https://github.com/bridgepatcher/BridgePatcher/releases),
recorded automatically by a GitHub Actions workflow when the file is uploaded.

Checksums are only ever **added** to this file, never changed or removed. If a file on a
release is replaced later, its first checksum stays here and the new one is added below
it with a warning. The file's git history shows when each checksum was recorded, which a
replaced file can't change. `SHA256SUMS` on a release, in comparison, is regenerated
whenever the release's files change.

## How to check a download

On macOS, in Terminal:

```sh
shasum -a 256 ~/Downloads/<file>
```

The output must match the checksum listed below for that release and file. If it
doesn't, or if the file is marked as changed below and you didn't expect that, don't
open it and [report it](https://github.com/bridgepatcher/BridgePatcher/security/advisories/new).

To check every file of a release at once, copy its lines into a file named `sums.txt`
next to the downloads and run `shasum -a 256 -c sums.txt`.

<!-- releases (newest first) -->

<!-- release: 4.0.0.2041000 -->
## 4.0.0.2041000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2041000) · published 2027-01-02

Recorded 2027-01-02 09:14 EET (UTC+2):

```
66e1ad9af83c68571fa4ea94b75a18288e6f968c395d3c84ea22cd3d5a2e0345  AutoPkg-Assets.pkg
a104a54cc74c018c57be177f68741f5ed7a6cc57e039ff459c8d6fa5c411c65c  BridgePatcher-Uninstaller.pkg
785332ffaa89585cbc743bda57fbfbef40602421ddbff163465e678156052c54  BridgePatcher.pkg
9555b81ff9ed09aa63356517972e078257441793410383ed01aa3829804667c1  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2040000 -->
## 4.0.0.2040000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2040000) · published 2027-01-02

Recorded 2027-01-02 08:40 EET (UTC+2):

```
3fd060356d520d8e7a792efb7b94c76332f31a2e1593acbe4ab51ae13de7e866  AutoPkg-Assets.pkg
8c58d5dce2de1d0112bd3166c2195d8bc0070fef374c929ed2c0456055db7ab1  BridgePatcher-Uninstaller.pkg
f0a71f69b21d69b0dd8db8ce25f12d45a4655c36a0253aae55d2f10f5de72dfa  BridgePatcher.pkg
d6f2d94120bd65eb66987777aa1c7b44e9d0d02368aee0d41f17be61ab334496  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2039000 -->
## 4.0.0.2039000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2039000) · published 2027-01-02

Recorded 2027-01-02 06:39 EET (UTC+2):

```
709ead77e6ac374e42805d8574284ed3a17ba88096e010dd25897185639830c9  AutoPkg-Assets.pkg
32686f353875e96b8b3abe81e319834a56c21ae7aad13ecebc5ddf75f388d0af  BridgePatcher-Uninstaller.pkg
00e8472a8c790fc0a5376b26d27d18e88473d018decb06a5ee8e3be71e31f880  BridgePatcher.pkg
0cb39f980dbb21adb82c32bf8a795e6a1f350fa7464ca6e22bcc00f20a5cf08b  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2038000 -->
## 4.0.0.2038000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2038000) · published 2027-01-02

Recorded 2027-01-02 04:52 EET (UTC+2):

```
2a8032bd2c98a78953bfe5183e2b2950f18945961496065a9c7fc033b3e7b679  AutoPkg-Assets.pkg
f1bd4e2c62d8a5326f3e899a2ea3646797ff84cdafefd48631ac08b42182a27a  BridgePatcher-Uninstaller.pkg
14c4d0f1013f577a006adbb7388aef2e5f3ee1737b813e60e60f8bda88c375f0  BridgePatcher.pkg
1ebf1ef410ee79a24f3d763a0f64b29d0c286320cade7352f206f5e7e3032887  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2037000 -->
## 4.0.0.2037000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2037000) · published 2027-01-01

Recorded 2027-01-01 06:54 EET (UTC+2):

```
6379b9dc76bd0b816c48445e1bd81f5cffb3168dac9223cdfb481b43eee10ddb  AutoPkg-Assets.pkg
5430d0c14dbdc6669f5ee777b6cc1c35d2ab6958f37f961e33e564f4406c584d  BridgePatcher-Uninstaller.pkg
45c8ee5858ff0033962ba86f440c1c0a32f84fc5683e22a370ce9a8cd52f38ea  BridgePatcher.pkg
a548086c28d32c65cbc82bed190517168bfadeb5376b25d8989ecfcdeeb543e9  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2036000 -->
## 4.0.0.2036000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2036000) · published 2027-01-01

Recorded 2027-01-01 01:09 EET (UTC+2):

```
bb68692b4db3b64a46cfec9b147a8fc37868b9d32386d91f42d2d1ccb22ad415  AutoPkg-Assets.pkg
c7e644eef68ad4888b7070787f06df21b6471d89819223a26608d3ce1f3fd24f  BridgePatcher-Uninstaller.pkg
ed36956619296b1355aedbf55063f7bd05dd1f107d0930940e65ddbc6545f697  BridgePatcher.pkg
a4fe2a43996e747f92f270c9dda257c76fef92d13928b82735693c869734baf9  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2035000 -->
## 4.0.0.2035000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2035000) · published 2026-12-31

Recorded 2026-12-31 20:20 EET (UTC+2):

```
442b93774f924e8e90df0629f080d94ceeb6b647c631269157f3491c9e4dae2a  AutoPkg-Assets.pkg
a3434ba8b330d42e632c3e67cccb5254591aaaceb34fd8370e9a0d84f1068247  BridgePatcher-Uninstaller.pkg
7aa793acea84b94fe373845970232a295514a2bcfb49b1840afaec3243e2647d  BridgePatcher.pkg
9b1e0899d73227f4eda451b28d1eaadb77879391b44e3555cb62156effab65f4  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2034000 -->
## 4.0.0.2034000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2034000) · published 2026-12-31

Recorded 2026-12-31 05:52 EET (UTC+2):

```
469d66273b21b3c7f2f30ddfe0340528eb4744e4638c9d29b825b0bb3ef4085d  AutoPkg-Assets.pkg
97fb67e05ec1808cb0fc40f04bf41ced66e0dcccf24dc4cb743099f2dff3e8bf  BridgePatcher-Uninstaller.pkg
cfed701da9d22e04d66a4717b22f6eb1543333daafdada2bd8d014b31d83e95f  BridgePatcher.pkg
ab8ef70bae5f0d6c796951924f13f07165f7cc7168279822cf1983d91b477785  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2033000 -->
## 4.0.0.2033000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2033000) · published 2026-12-31

Recorded 2026-12-31 03:09 EET (UTC+2):

```
1b68c904d7bf0e21fb93983771acc97a1ad6258c07f6ad9670a7ce469e772029  AutoPkg-Assets.pkg
2b7bf18b3de1ab98be6cdf20a66104a1bd8437b469955868ccc456546bf0d0ec  BridgePatcher-Uninstaller.pkg
55415870492cf1aa7b1986f3686981da6d5f4555fbb22be4155356aad149a692  BridgePatcher.pkg
00480523d00bf7b1fa178e732f603b34afda2d787b89ec5b12c614d7faf1a9f1  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2032000 -->
## 4.0.0.2032000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2032000) · published 2026-12-30

Recorded 2026-12-31 00:04 EET (UTC+2):

```
87c5b170247204653d70a1f496e258b9904fd836bfd8258f48ada4f33dca83fc  AutoPkg-Assets.pkg
7fed16b29645ffdff8220e940850849e1e2ce09a3748a795655cb693f748f1df  BridgePatcher-Uninstaller.pkg
1f676a48721c0819440836daab309b4dbe6132ec7941f7ee3c7467e47af8b04c  BridgePatcher.pkg
76f869ef5bba63a248de236a955253724999de9a0abc7f2a263903726a5db8b5  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2031000 -->
## 4.0.0.2031000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2031000) · published 2026-12-30

Recorded 2026-12-30 10:58 EET (UTC+2):

```
cc790a03e7b9d0226a206ffa6a0ec92cdab910ffa7f6ceb46b4ebb1550e7f3ac  AutoPkg-Assets.pkg
55953f5aa96695c8bbd0d8c03e777512ffa3471262d2860016b83db45a0945b0  BridgePatcher-Uninstaller.pkg
943a10163058fe76ff7e4f161888d258ae39b75ed1ce320b9b56ef83c6a267cd  BridgePatcher.pkg
a614463e4935fc4787dae7a384f4178041bdceb189e9a19fc4d844331f1610ba  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2030000 -->
## 4.0.0.2030000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2030000) · published 2026-12-29

Recorded 2026-12-29 20:41 EET (UTC+2):

```
1ad77492a7516f99ae85e05fd0ccc2514b114452e3d99f0b6397e44456bdeaf3  AutoPkg-Assets.pkg
708158e79538b8aab23d3a2adab8a9c58c9e8be790be79beaf26c04a6e2918a1  BridgePatcher-Uninstaller.pkg
c59c3f592a39d5f5abe400ae2eb0d45cf517d1fe7e51f1f086d4727e7cfc9082  BridgePatcher.pkg
c132d15be0ec68480f5a7214752a58de1954ea3479f1ebae62897e9def849a5c  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2029000 -->
## 4.0.0.2029000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2029000) · published 2026-12-29

Recorded 2026-12-29 17:43 EET (UTC+2):

```
a43716e99bac1a75a5c414da447a6976e3a723b1f6a1b7940cbb548ea8c66e1c  AutoPkg-Assets.pkg
dc5190e0b73cb48eaba49fefb3eaf87019eb77551b1f2223f4324adf8f612db3  BridgePatcher-Uninstaller.pkg
27eef4cbac89669cbc00c99d7628364c04554e6281c1fc19e8847ff52cdf452c  BridgePatcher.pkg
f766e37e53aa816132a7fa9fe5ce9c5ed6a43002ff4b77123b5e49e7886daa17  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2028000 -->
## 4.0.0.2028000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2028000) · published 2026-12-29

Recorded 2026-12-29 09:07 EET (UTC+2):

```
345b10f981c112a45d01af00d3ecd39632db382d2cec178cd60be37b8c7ab7e1  AutoPkg-Assets.pkg
802f94822701bb2c637c783dcd989f8882f1e3e4715552c63f7187499b027cec  BridgePatcher-Uninstaller.pkg
88541d7f691b95d9f34910b0354339c19d0cf5e4ed2010a611367f8b46fbffc3  BridgePatcher.pkg
8b3df2d14d6f166c019d2df47798610edbff84c055be5016a254c2675bdb644c  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2027000 -->
## 4.0.0.2027000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2027000) · published 2026-12-29

Recorded 2026-12-29 07:11 EET (UTC+2):

```
c01102ebe40b994fa30a4e50dc9f13097f3b4fe3301509018484351ed326044a  AutoPkg-Assets.pkg
a68c453fcd475401eba13ee357b7665aa9a9269419af4eb8803f00fe421af8d3  BridgePatcher-Uninstaller.pkg
b0538552b79d7d45e1c31191ef7d0869cdeda9a7950eba964810918665308b00  BridgePatcher.pkg
65b3cee8fe801b8f2805a3b81fe08e7769b4595b24b3501d92cb1e1cd5390413  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2026000 -->
## 4.0.0.2026000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2026000) · published 2026-12-29

Recorded 2026-12-29 06:01 EET (UTC+2):

```
fe9426cc901bcaa8333b1fc08d7b5a3a770ac5f86d5d20923cd5f05dcc873438  AutoPkg-Assets.pkg
e05d46ec7cb1ae7e368054d29bf81659ed21e74222477a0b1286d6ce59b21e29  BridgePatcher-Uninstaller.pkg
a3ca4638f6649986def0c649524d179fc3457e9f98ef8b6a9a00b6637b428d67  BridgePatcher.pkg
d7ccb5ca388f19de35ece9ab69598560a3f79952aa94165b5bdb91fbe507bb98  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2025000 -->
## 4.0.0.2025000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2025000) · published 2026-12-28

Recorded 2026-12-28 21:03 EET (UTC+2):

```
663611caa4f6478f4886449b59da3f920581f4ce9a59c476df3ce5f167e0c0ba  AutoPkg-Assets.pkg
08e3e74092ab5dcd33d130c684a2403d1dbe82c1b095cc2f9e83fbec6dea2814  BridgePatcher-Uninstaller.pkg
be88d9662a39999cc70bb995380d51d758264588b248028fc9f21a5c00444d60  BridgePatcher.pkg
2a0a8094cb75c61480acc0f5fae8860d701577832da68a508340a5c1ff1fa688  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2024000 -->
## 4.0.0.2024000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2024000) · published 2026-12-27

Recorded 2026-12-27 23:30 EET (UTC+2):

```
49b9e4491aba448bef17a12d62c867f1558659951ee68aa32e1c9dea57d3fe2a  AutoPkg-Assets.pkg
2aa5e4e8971f5b915dd99387a1eb9161d86d113b57e04d23cda014317947dba8  BridgePatcher-Uninstaller.pkg
02d29f4a3fe5ecc304aad794659cd38f05efad2ec6079d516a7a8c419fee5d63  BridgePatcher.pkg
d71db32478e3548fd0dc41b3c5dafe6b2b19ccf197d1170e56aa87eaf1863f12  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2023000 -->
## 4.0.0.2023000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2023000) · published 2026-12-27

Recorded 2026-12-27 13:17 EET (UTC+2):

```
814ffd75315e2dcaff54c821056b3513982f4c5836c7f8183c7e63bd82d6b501  AutoPkg-Assets.pkg
69ddaca6e1fc95ea4a185bddc845ca5463e8fdb79b5bb533f970594a355115f1  BridgePatcher-Uninstaller.pkg
558f1592f98013255919bbf7959a747c929b28ffded3c9ed01cd1c6b1a59f8d7  BridgePatcher.pkg
f1773c168565a39d39cd6de7be091e68cc5fcf4ead477fb745c555643bee93b6  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2022000 -->
## 4.0.0.2022000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2022000) · published 2026-12-27

Recorded 2026-12-27 12:11 EET (UTC+2):

```
036ae4e3e37c147cdae4b286b73df802433d68e844453d1c37ef38f6273fb892  AutoPkg-Assets.pkg
e98efe1bb74523cadd350b263a7f2142144c035b066d00222f489ec7171a709e  BridgePatcher-Uninstaller.pkg
e426adef788e8f165b10dc57280912eeb8cc6fd0391cddc0c55d8bc13065f034  BridgePatcher.pkg
352dfe70c5b19e02f099f05454e1f1ac5b07c3af4c72ef718794e86d85a8e2b2  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2021000 -->
## 4.0.0.2021000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2021000) · published 2026-12-25

Recorded 2026-12-25 22:37 EET (UTC+2):

```
f104a5635da1efb4fb1e0cc676bb68bee43009491c57027925c918611ecd5410  AutoPkg-Assets.pkg
71da2548fa7bbc02de326389d1050872d847bce46329f2ee1f243b5aaf162bd8  BridgePatcher-Uninstaller.pkg
9cd28a6b3ee1e41958476c38454f49ad9afea8b59d33d1ea6909577bbaaa8362  BridgePatcher.pkg
6b948cce978f053d65477410bb3df733ffc0c94958735c37f4ef4d60a107b22a  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2020000 -->
## 4.0.0.2020000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2020000) · published 2026-12-24

Recorded 2026-12-24 17:58 EET (UTC+2):

```
ae465f33d31a9cf0b43f2a94b12fdb7ba29198f3f919be376cdfb95c1aa9e13f  AutoPkg-Assets.pkg
ec5dcc4664411b3d20498ac52f19ef97925cf754a8216d5502cf45d6072d8bac  BridgePatcher-Uninstaller.pkg
e31b0d66de1127a276ffb8ef1cfdd3ccbd16f14b40c49f5751cb10aad5a80dcc  BridgePatcher.pkg
0e8add88c121bb67a22797ae735b89899ad78f952c6558c5e65be09a6b14515e  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2019000 -->
## 4.0.0.2019000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2019000) · published 2026-12-24

Recorded 2026-12-24 16:28 EET (UTC+2):

```
32cad963c0cde5f48f56cccfb36fd47d4c2c4cccabcfef1e061fd1e7e80401f0  AutoPkg-Assets.pkg
5a928779b39e6765116023b22e0bc195dac2ec8614e6c7f48e1c567f5deec114  BridgePatcher-Uninstaller.pkg
5f8237b3a509e2a9e3e386beb707c02494f8e3d7ec38e4188a1b286c82aec7fb  BridgePatcher.pkg
080130415962104a0ef43c4cfe5c8024a7509650202f3419a83af3c019829f87  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2018000 -->
## 4.0.0.2018000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2018000) · published 2026-12-23

Recorded 2026-12-23 03:08 EET (UTC+2):

```
56f1e753c2a47701ef529c614db162edf4a46c7bf92c58129ce6335868a8ab77  AutoPkg-Assets.pkg
6927c23f5d9d9474083e1dc834ff8874bf30d5eba285e090db2b8878f27fced5  BridgePatcher-Uninstaller.pkg
c0298fa4d3475945815fd7d6dd05bd8d7fdfbeba85297a6a145f714ad6b59e13  BridgePatcher.pkg
01f0c3d3fe747d14b428b356f8a22c7e22a70e913c83f9e6a0f4d38b47615f9e  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2017000 -->
## 4.0.0.2017000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2017000) · published 2026-12-21

Recorded 2026-12-21 23:22 EET (UTC+2):

```
8cca791ebf225dace5120e8ed391078174bd92d56fd55c917c6fc8d3374dfe39  AutoPkg-Assets.pkg
e1f6530bf1c0b21f8e77c88d6269e27b27835753d55c425d15a468f4fca639ee  BridgePatcher-Uninstaller.pkg
653f184e90ab5d7244b1b0e4c8abfe473e9018cac16348491c0bd5d40f0008cb  BridgePatcher.pkg
5f16d157b0bc01e33e6b7a56b48117a7bbb2b387016c465afe9451e8074daca8  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2016000 -->
## 4.0.0.2016000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2016000) · published 2026-12-21

Recorded 2026-12-21 08:00 EET (UTC+2):

```
601531272d002fa9dc978a9a90e25b481f8e03b93af407dda2b11af70abc2009  AutoPkg-Assets.pkg
492a5348acd3a8f6024b51b79d43a6fb11b45a4453f240c188e21d4c61380986  BridgePatcher-Uninstaller.pkg
f7cfb3326841cfee2c702429f7f9b342548f19bd5f1c6a222592c3d1a7d379a1  BridgePatcher.pkg
e5293f801616250dc1e3cdc961bc5d70c9c121e921b0268c119b274e3dae86f6  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2015000 -->
## 4.0.0.2015000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2015000) · published 2026-12-21

Recorded 2026-12-21 02:39 EET (UTC+2):

```
a1da8116af99bc82779aa85d8aa7c7c1de0628283bb50b23848a97d4dde05193  AutoPkg-Assets.pkg
1dc755b4b033cb23e29e3947cbf686b7f408203294d38f8cf58adc4c01c80dbc  BridgePatcher-Uninstaller.pkg
20b84c804553a41a06c7ce7d20982b5eeeecb91dab891f42c3f439bb516ff8e5  BridgePatcher.pkg
ea1f50e94517a3adc818f5c02e7cbe6fa363184133179c340e113999a1a88713  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2014000 -->
## 4.0.0.2014000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2014000) · published 2026-12-20

Recorded 2026-12-20 01:32 EET (UTC+2):

```
657ed58ebb126ab468d63572904ae366d06c52425eb5ff53a918df55b273c17b  AutoPkg-Assets.pkg
430153a8e7b9d122eb0c8d1779d91113a30e53dc5a0e4e5c6d61ac441025432b  BridgePatcher-Uninstaller.pkg
d783926ccd0e5cf0b97e277ab3861f503f4fcb4c328b2762672ec284f38e207a  BridgePatcher.pkg
68fc7d4b19b4d9733e15df3faad848e49a67c86aae8c7c7869570708c81580d4  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2013000 -->
## 4.0.0.2013000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2013000) · published 2026-12-19

Recorded 2026-12-19 23:09 EET (UTC+2):

```
c7e0ff9017766acb835b19678472e499942040c494276a4efafd923c5ab1e007  AutoPkg-Assets.pkg
bc2c22a34259af1846a62b7b5790cf8af76f04af9e90a5ef562e86e26edae17e  BridgePatcher-Uninstaller.pkg
d811fbde6fb07b63f41799bdcfc1e0162c77f7414dcd0c4f2ba12aab2aae6dc9  BridgePatcher.pkg
dff8a28089c62ee86d26bff1d2e587962428efc3c7a57e0e1ad0769eef07193d  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2012000 -->
## 4.0.0.2012000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2012000) · published 2026-12-19

Recorded 2026-12-19 16:26 EET (UTC+2):

```
31df85c27c34a071800491257c41c19afd197ca310f1ad6467c60ef80f951b62  AutoPkg-Assets.pkg
8f581303e8609ea87624839bfaff0bb8c228a7fc4c07ce7a1df7d852019f9825  BridgePatcher-Uninstaller.pkg
64df74a0f11fd9b5ba1af908771ae7bbc1eacce2c57cf88bfd09c397428fb27a  BridgePatcher.pkg
143cede4341f8c1057f8218d0ee59d46eca6d62f486776eccc6801f5d38b7dbc  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2011000 -->
## 4.0.0.2011000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2011000) · published 2026-12-18

Recorded 2026-12-18 10:48 EET (UTC+2):

```
b638208c7663ec1fe83c0916e843c7848f85468ad75a5b58b784b1b2bbabeef0  AutoPkg-Assets.pkg
3344e7f3de87094f77665aea886da4c6e60772243fc7b4a9011667101002e42f  BridgePatcher-Uninstaller.pkg
adc1b62f29a8993d6f59e4047c323c5e9c2ae9919e75ca99e91465dd16b778b1  BridgePatcher.pkg
168a95cac7231f0d5be988925482de4747e1e78ed7f5d83bbc8b205aadbea566  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2010000 -->
## 4.0.0.2010000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2010000) · published 2026-12-17

Recorded 2026-12-17 07:37 EET (UTC+2):

```
8a4ecce8fd060ba7eed42f4b4d0b2b195d90de7d427de5343ae93b866c9e3828  AutoPkg-Assets.pkg
881c438cbbfa23d1b728825fefaf44bb43621c9e8f5dc84f8d7f2dc88eeeb67d  BridgePatcher-Uninstaller.pkg
bef1588de1b566929ec2ab5806391d181e33ecc2b36847cf837c04b4581d2f8a  BridgePatcher.pkg
529c24ba507f7e9c614b70f76cd9ef2d7a8b2371aede3e6fcf446de92218f9bb  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2009000 -->
## 4.0.0.2009000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2009000) · published 2026-12-16

Recorded 2026-12-16 20:26 EET (UTC+2):

```
6d0fd99fe1987c07ca4dcf336642d0b53d31a37f15b9e8361fb643660c9055ab  AutoPkg-Assets.pkg
d3688af00e7b4392d2c10694b868908eb073fe4ac388ccd9c12734a9164b73ca  BridgePatcher-Uninstaller.pkg
d569d5deb06085e7a89f4ecd331136694846c19ab67be78d34902bdb8c640d5a  BridgePatcher.pkg
be9d458d235b5c91b5c73c0da1b619f6188fec6ca295ca0651d6eaed144ff815  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2008000 -->
## 4.0.0.2008000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2008000) · published 2026-12-16

Recorded 2026-12-16 06:54 EET (UTC+2):

```
92041c04a31e8db862c4c3ad383984667a8bb51d6503cf28855a8e6517421c5a  AutoPkg-Assets.pkg
3cc349b3f61c724dc224307bf4db716f7bac8e8ae70f8da6af9b2291e4f83074  BridgePatcher-Uninstaller.pkg
5a23d73e351e5a4cf1b5e9c1cff066efbac12ef355cb081515074e24860242ad  BridgePatcher.pkg
ef4983f28d348557dacd1cd88efe478a084e7452872c1d7d0ba223daafc4f929  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2007000 -->
## 4.0.0.2007000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2007000) · published 2026-12-15

Recorded 2026-12-15 21:30 EET (UTC+2):

```
23125aef18747085470ef9119d03e69be06e0111f74125fa72258735e8727346  AutoPkg-Assets.pkg
0faa074b3a11fa3221ac44be541d82dc750e033f1258c292dc8b01d421b8cfa3  BridgePatcher-Uninstaller.pkg
70b8bb33e07c0e594d8489e6342d7bc44d1a8412ad0b178e0fb930a1560c209a  BridgePatcher.pkg
af05da3b0b2524596149cef57ba5a9e03ad3f5bf347cb2f589a9eb83180350b0  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2006000 -->
## 4.0.0.2006000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2006000) · published 2026-12-15

Recorded 2026-12-15 07:51 EET (UTC+2):

```
d1dc08fe173c9f81099ab18f38d0a03078d22d81e37d2ca5b5594fd4f017304b  AutoPkg-Assets.pkg
ede2f7ff2686aa66d1034de83f14b1bdad7609063e7604ed765d686f1b3f864c  BridgePatcher-Uninstaller.pkg
04121c23423b30351f73c5fdd74ebdc748a5f52b19338e97d2b403022878ed54  BridgePatcher.pkg
8a3782af7cd8674d584a4cbfaa4af0257bfa83e93b8eaa2f3e0cb57383a32fca  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2005100 -->
## 4.0.0.2005100

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2005100) · published 2026-12-15

Recorded 2026-12-15 01:36 EET (UTC+2):

```
0eb9a8628d3e810758098bca5fe32e0b927adf3446442836dac399ee7318a7a2  AutoPkg-Assets.pkg
8396f9f3f4ec7d7748fc89bb2d7a0b163d466fd40dc288f05eb2c64af5596ba6  BridgePatcher-Uninstaller.pkg
636858d7c6cafe5891cfd66d39b3f2c8577496f403b45af5627a6eb5ce1c85ed  BridgePatcher.pkg
29bf919547765a3f8f505eaf74baccbf43b5b1486b05783b83e342cfe5d9d950  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2005000 -->
## 4.0.0.2005000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2005000) · published 2026-12-14

Recorded 2026-12-14 23:38 EET (UTC+2):

```
f0ea43cf4109151d36a2c73464ca765bd7a935703c0a86e7e3c7580c978be941  AutoPkg-Assets.pkg
34bd52ffa627ed6f0981df4991cbcce3fe40018776381ab6090fdd5c5d600daf  BridgePatcher-Uninstaller.pkg
cc1721c8478dd18e8344df34d92be16388b8463a3316e1f27f4733251a00b600  BridgePatcher.pkg
9eb08add21c36fb169917b582b2b592c72d831f392916a5f1da98bcdc428591f  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2004000 -->
## 4.0.0.2004000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2004000) · published 2026-12-14

Recorded 2026-12-14 18:45 EET (UTC+2):

```
b2fce3da021eabcc9c49cf3fb0de7ef1fd2f8708b8fdd0b1f490c5df4ed12eb4  AutoPkg-Assets.pkg
0fc7c3fd0cf5f94bb0373461277dc5956923538149cc1c2185cab68bd5e19f98  BridgePatcher-Uninstaller.pkg
dada40cb2ddbcc4d3cdb2eb05933b52c7cbc8c47eaf253076ffca0833e348f2d  BridgePatcher.pkg
b7da514c2205a7bf786e22a44a71c46409138dd2cfeba32d038fdc9bca557798  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2003000 -->
## 4.0.0.2003000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2003000) · published 2026-12-14

Recorded 2026-12-14 01:50 EET (UTC+2):

```
75abda6e7ac7f1e57ca70b32c44005a058c05bc61d128f559e47290d60e5cac5  AutoPkg-Assets.pkg
25691c863a365390992dab06808ebeb7f246af2ed2b1234c2b58e197fee99905  BridgePatcher-Uninstaller.pkg
85b16bb09a02f1bf1e9fdab1b583119528cf2e2ba183eacc7df48511b6741a16  BridgePatcher.pkg
aa5409f207929aeeaaf034840abc8754692d7cb070a973a5c80fd943f6dd9356  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2002000 -->
## 4.0.0.2002000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2002000) · published 2026-12-13

Recorded 2026-12-13 04:05 EET (UTC+2):

```
b97d3d9781d3392a48489a436d01c74e0ae420538c56198e772ade75fb48d95b  AutoPkg-Assets.pkg
4b8ae23e9181f3792fc33ae2c1bae955be59ccd5ed6fe447fd0d7b885106b416  BridgePatcher-Uninstaller.pkg
04b649f0522377d1743b3d8b4de1db04241aa6bf8521e1c18a86cba81381a1f2  BridgePatcher.pkg
a45f52e060af70f95880be9b46f32bdd373272cec4187e0f62ff6cb8102e849c  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2001000 -->
## 4.0.0.2001000

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2001000) · published 2026-12-12

Recorded 2026-12-12 22:24 EET (UTC+2):

```
60ea9085a4d55463755a8185a4e2e52b840fc96bac2a77a96287ca2eec999527  AutoPkg-Assets.pkg
87e082c0033b68e4076b6ae804e1f322c3b9cd906536a98ca14acfbcc6245bdf  BridgePatcher-Uninstaller.pkg
f25500e204a3e98eee0a5651f4a5d53c0772bf6b9f9800648bfd33e1b8a4173c  BridgePatcher.pkg
88ca90be419fd52a7ccf49683c9d4c75a90c3b7469bbc2354e433ebccb3982e0  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000104 -->
## 4.0.0.2000104

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000104) · published 2026-12-12

Recorded 2026-12-12 13:42 EET (UTC+2):

```
ef9362195b131fcf48de67bfcc8dfb536844f45e0b0a541f74ffb78f048aa32a  AutoPkg-Assets.pkg
7dee6a57f880c0ab1bb3913c8373cac382bcd79252b2f2f28e4d0a3c6c99ceb0  BridgePatcher-Uninstaller.pkg
54ffaced82887dbc6084e96f5c8a1ef22ef9fd8ad454b3e89f71aee3104c85fa  BridgePatcher.pkg
152b7601efef982b9553b08ec9e840b4010acd0b472e68d77c79c6b6067e1774  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000103 -->
## 4.0.0.2000103

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000103) · published 2026-12-12

Recorded 2026-12-12 12:29 EET (UTC+2):

```
7ef1dd0da825cc2c36e3b1e6799b4855cfff1f127e19cd7935fc3507755c0a41  AutoPkg-Assets.pkg
be09d8ae93623ef99d2773441e2dd55aa717eab25994de90aae86e4ad3eff6ed  BridgePatcher-Uninstaller.pkg
6d352cd3df7afef8156ad055651efe08495ea3f2aa389314b52bf953b5d62929  BridgePatcher.pkg
3046cac9107ceb94c66689c2df83247d9ce17e1a945b48ee116e25a650653bf2  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000102 -->
## 4.0.0.2000102

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000102) · published 2026-12-12

Recorded 2026-12-12 01:45 EET (UTC+2):

```
b09c4d8351bfcf02b5f07eb7cfd223d4c038e98ae29d8cbdcad5eb657a9ef3c0  AutoPkg-Assets.pkg
5a7e07976a3ed3bf609c1740ad5447172a17e8257e18291cf605a8ba355ed3bb  BridgePatcher-Uninstaller.pkg
fde3b202ff812c518752fd2518594c8dae2cb20d3e7c01c082d4b4afcb0cef54  BridgePatcher.pkg
6e2fbce9f7d8fe17541fd97aa9f6ec7fb96fa15eb2a8946e4c548fce64248bda  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000101 -->
## 4.0.0.2000101

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000101) · published 2026-12-11

Recorded 2026-12-12 00:19 EET (UTC+2):

```
4c91e1a319c456c62bf236b191c5070b300f3a20c55ceae5805abbbb414dbb4d  AutoPkg-Assets.pkg
0ce98bce17825596ce7f77fbc5e2f613d72bc030a7cc7cd22f0e56ec6c8faf8d  BridgePatcher-Uninstaller.pkg
ff42b86c616afdcd821c316b3085759a84eafcd0a071819a00de41d9d1b7eebd  BridgePatcher.pkg
b724529d55359f31aae117cc34c5ad42edc59131169ecbdf373a3b7b8dc0c8b9  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000100 -->
## 4.0.0.2000100

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000100) · published 2026-12-11

Recorded 2026-12-11 21:32 EET (UTC+2):

```
d7ef56ca3c67612de070add83eba3552582d75bf4ba2ad7289bd24133434034e  AutoPkg-Assets.pkg
dfcbaa201c3359672fa03d59b4f977e111e936db6f4e3afad8dbc864963bc92f  BridgePatcher-Uninstaller.pkg
66136cf40320302e90ea1726058aed153c4f75e6994ee46385990b5caafa4354  BridgePatcher.pkg
9e312c9478f66c63e2ae51617b83a5ca1efb3cc15c366569d568852f7c1a4bf9  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000006.2 -->
## 4.0.0.2000006.2

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000006.2) · published 2026-12-10

Recorded 2026-12-10 14:31 EET (UTC+2):

```
c98502795124dbea81ed6dc137074511d56b461ec9c7097cd441d792cdb044f3  AutoPkg-Assets.pkg
18f070ca6901adbd569e1d4f9c604857d98097d4de5f7a4dad70bcf27ac56fb4  BridgePatcher-Uninstaller.pkg
9a62671a099be97c2bf4684460515969ddaed7a307d6187fc2f95093cd13c824  BridgePatcher.pkg
48c6edfe385f8e92d49151c836ac5e8d431650bf545837276a34ead715a2f594  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000006.1 -->
## 4.0.0.2000006.1

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000006.1) · published 2026-12-09

Recorded 2026-12-09 00:49 EET (UTC+2):

```
1abad91c3f5a0386024a746d83560c767b1576766b238bd2ff6aca477d4c12a7  AutoPkg-Assets.pkg
b2cd1567ba067695725c5cacd9bc4f2ec087251a4b070b4faea02d555869610a  BridgePatcher-Uninstaller.pkg
e75ab3d9105621843462e52079eb7811bfc8be9f376d764dc42584ece1185b0d  BridgePatcher.pkg
6e0415e1358260e338e941b67a3e23a47694d8a73d1cf1246da173d1d36f9420  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000006 -->
## 4.0.0.2000006

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000006) · published 2026-12-07

Recorded 2026-12-07 22:34 EET (UTC+2):

```
66d7f97d05f806ea109d14c444314584463593a9db019bfee21de17a26aa92cb  AutoPkg-Assets.pkg
47f23817935287fe1f973405c4c2978530566bab03eceac45310c5d7d28c60d4  BridgePatcher-Uninstaller.pkg
9fa74e722b28bad654045d564f50ed027080202de9b00e867bce767506f6fb3b  BridgePatcher.pkg
e88e7304832ac59272e12cce55e148fce9f9496835235cab0c9d3aba341ef9ce  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000005.9 -->
## 4.0.0.2000005.9

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.9) · published 2026-12-07

Recorded 2026-12-07 21:13 EET (UTC+2):

```
200a00edac525a292551f07427c1d875117b3155e42eec2bcea80900ccf93aec  AutoPkg-Assets.pkg
6e240faf382c3aa3ac19f63c2e7b7bf3345f864bf234c900903388b1dc08c2c4  BridgePatcher-Uninstaller.pkg
aca0a9e40dde0159e70a20b34ad8ed3b18fe793886c4c84b7f851bafe8ec78e5  BridgePatcher.pkg
49563457a446e8e752e4f3747095bcfcebc45498202fdb2ee17a47c2151ac31f  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000005.8 -->
## 4.0.0.2000005.8

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.8) · published 2026-12-07

Recorded 2026-12-07 16:31 EET (UTC+2):

```
4c4a656098913b95c286ccc8b9eb0bf35df1d79f0f1afb75630f08a451ac9838  AutoPkg-Assets.pkg
32dd82c1b47a3e60e43eab84b8f73cbe12002ba324146cbc011fe353cdb1c440  BridgePatcher-Uninstaller.pkg
d599527cfae93ff5a9010c8e7b9f38f8a8cb70950715850b5069752034fb4f4a  BridgePatcher.pkg
60d1478c85159f3b870f3026310a0ab51ce11707884fe683626ea7a8f69ee3c4  BridgePatcher.pkg.sigstore.json
```

> [!WARNING]
> Changed after its checksum was first recorded, recorded 2026-12-07 21:51 EET (UTC+2). The first checksum of each file is the one listed above.

```
013a61ceb593d378640930716b72b417439e8ddd4c9393181dc24baeb80a7218  AutoPkg-Assets.pkg
3dd7954807ff7b1f22e2c58d06c7629677b8c2f7d72152256ff7ada4770723e9  BridgePatcher-Uninstaller.pkg
97ecddc68e8999ce3185f6413b9e64dbaedf160ff90e3ec6a65b210d54bddea6  BridgePatcher.pkg
622494c64b75d649dba3c2764522e204a7df4e695fc8119583a718b4196bfd20  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000005.7 -->
## 4.0.0.2000005.7

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.7) · published 2026-12-07

Recorded 2026-12-07 15:52 EET (UTC+2):

```
d194060c4b6378f1952a2398eb3f487106ba186e76271cb7434cfdabcfdc77f1  AutoPkg-Assets.pkg
8d265482eabe9baa508ecd898a9fc62947751590016a95a75fdc62e9551b5294  BridgePatcher-Uninstaller.pkg
4cd0437a3deb4740951d7d224878488cac6b82ae365b720905b748e4b888838e  BridgePatcher.pkg
4ff881e452085dfa92807f1576a06e33c1cc0786cab162e4d5dc599a1f3f9c99  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000005.6 -->
## 4.0.0.2000005.6

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.6) · published 2026-12-06

Recorded 2026-12-06 18:07 EET (UTC+2):

```
d1597766c69b3f680d630c230b97a1bc14225ccf3143e86e1325f79f7de1b700  AutoPkg-Assets.pkg
3e3d57cb214c4620b8656abbcd9c209ac00b5f309420ad5ba610aa2bcecb8f47  BridgePatcher-Uninstaller.pkg
65531328faa4c2165e0906f9e78cf9704bd49fcce21d564996fff53fc4f536ef  BridgePatcher.pkg
2f4e34176e46955a85bab7d97f3a647f00746c7929e534f088e22145cd7304fe  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000005.5 -->
## 4.0.0.2000005.5

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.5) · published 2026-12-05

Recorded 2026-12-05 15:14 EET (UTC+2):

```
6414d41f0af12b4b2318d4197a4779bc9f3c4e0ff50ea083244c9bb66aa8f80f  AutoPkg-Assets.pkg
030de504045a47cf27555d43699f58b6eb4b3238ab4be00393c66315e0452012  BridgePatcher-Uninstaller.pkg
b978cea15940c7c5073d8c5547d31ca14ed969ece2e8f81133526079eaf65462  BridgePatcher.pkg
22a258d2258ebca96ae255d54644c5d40c261f0ca17cf373cea836136e05e8d1  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000005.4 -->
## 4.0.0.2000005.4

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.4) · published 2026-12-05

Recorded 2026-12-05 00:58 EET (UTC+2):

```
d123ee07735c8fb3dd695f17e2e17540f417d48d2116a26bfdc2fcccffe12c16  AutoPkg-Assets.pkg
704c9736d38a8c00eec422ebd83b755af349d09fa32a05b8b54059a6c5e71d8f  BridgePatcher-Uninstaller.pkg
124628c1304cf37543dd55a22e24362fc3d9fb8dffc2cc69ec6bfdd77c8f92a2  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000005.3 -->
## 4.0.0.2000005.3

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.3) · published 2026-12-04

Recorded 2026-12-04 00:32 EET (UTC+2):

```
f3e2da37bc6737c61b0f4aadecd871b87a54d625125dd24179792d659183841a  AutoPkg-Assets.pkg
211224a6f4f69c189d577e6c5e00c97ca303853232d1fdc665431a25fbfe671a  BridgePatcher-Uninstaller.pkg
e2088e252a9cc985f138b932e09c2aabcf7201b7cb8ac0e3f0b5de77d767d59c  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000005.2 -->
## 4.0.0.2000005.2

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.2) · published 2026-12-03

Recorded 2026-12-03 05:19 EET (UTC+2):

```
67949ed8883633253919db603deb65e7ee4b8fcd518574686894cfaaa49fb696  AutoPkg-Assets.pkg
91206bef1c320d235e17f02990c8bb6c96d9dfceb37e6c663d603298b571b3d9  BridgePatcher-Uninstaller.pkg
dc077ddc1d1565d8a174763fae7bcc3e700faac945c7546f8b831523cf1e0f89  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000005.1 -->
## 4.0.0.2000005.1

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.1) · published 2026-12-02

Recorded 2026-12-02 21:25 EET (UTC+2):

```
7f3233c1c59a093f71b38da06ee10092f19f6a70e0616f98e169a68492f3e7ae  AutoPkg-Assets.pkg
4191b8fe01f9b3928d727cd89d74fb61bcb5de08e2e94e88ad706addc32d33f9  BridgePatcher-Uninstaller.pkg
75ec34bb1e5d3e7edda4b1314400a3acb74adb92468cc1ad1676384b53e215ca  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000005 -->
## 4.0.0.2000005

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005) · published 2026-12-01

Recorded 2026-12-01 23:17 EET (UTC+2):

```
f43e40cf1d11d3d0bc3c53e6384493b73e9b4b6b258314f31e25678335ad8bba  AutoPkg-Assets.pkg
2a7ce0cd54ba687a1a97340c75fba956851c9d35f3444fcc33ec0e45e5280b8b  BridgePatcher-Uninstaller.pkg
3a7a56b193db0d7a7a886828e4dc0c0a6c839736794d9b77072c1d40f956ad2c  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.9 -->
## 4.0.0.2000004.9

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.9) · published 2026-12-01

Recorded 2026-12-01 18:47 EET (UTC+2):

```
30a6a39a351225f68647921cc1eb49866af0d793aa37d52918eef8b8c6cd0db7  AutoPkg-Assets.pkg
dc063e66b87f8fa3a684a725cb78095fd83c27bb7aa189432f69671b7a4648b0  BridgePatcher-Uninstaller.pkg
f27a0068ac92f719c8bb7d58ad215293f6900ebb4e458a2a7d64a79629ecfaeb  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.8 -->
## 4.0.0.2000004.8

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.8) · published 2026-11-30

Recorded 2026-11-30 19:15 EET (UTC+2):

```
ddb56ed7fb1fd507a8a742b37db3844136d6e833f8e8929d88002589ff790e8a  AutoPkg-Assets.pkg
994610270cea9db846a0e6f5852c81057130c61875e2554e25223c28fd3f19d6  BridgePatcher-Uninstaller.pkg
3ccbb54da8559a1f1df418db25aecc9aac4de9758384fb1c3b4af7b67dad883a  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.7 -->
## 4.0.0.2000004.7

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.7) · published 2026-11-29

Recorded 2026-11-29 21:02 EET (UTC+2):

```
25c251b1a963a7bf2c3c444ee82e5774e49d5af46d88b42d62e10ecabf44c52f  AutoPkg-Assets.pkg
0009d7b53ad1f033a99a3950a4b49aef1bad8e3ae2500690ab4235d73b860aaa  BridgePatcher-Uninstaller.pkg
a8a500fb2689069a62f619e23c0496dffc2dac3c8f9c1a4ac06cffa891852b50  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.12 -->
## 4.0.0.2000004.6.0.0.12 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.12) · published 2026-11-29

Recorded 2026-11-29 19:22 EET (UTC+2):

```
db672072e9f7124de4f6664a5d2c97c0a894db8d1060a765bbafeda66f28c344  AutoPkg-Assets.pkg
1b49eb64bee0de44b99ce32b0c7503c2367d1d4e714ae6de42ee4f9238f6372d  BridgePatcher-Uninstaller.pkg
2495283d7963a5d2e8a29c792625675c51497169983ec09f175ed0551aa8aae9  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.11 -->
## 4.0.0.2000004.6.0.0.11 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.11) · published 2026-11-29

Recorded 2026-11-29 16:23 EET (UTC+2):

```
ad8d096aaedf356f299d04c92d524a6bdc0f6fcae009314c72f5b0241f84cc3d  AutoPkg-Assets.pkg
cc6de961912384813fe981239b042cca76607701ea16d7faeea5738009791b43  BridgePatcher-Uninstaller.pkg
293be2cc00b4f5b6787f415b50de4a4a21e6192edee389e1247ac7a4e7afa604  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.5.2 -->
## 4.0.0.2000004.5.2

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.5.2) · published 2026-11-29

Recorded 2026-11-29 15:54 EET (UTC+2):

```
45178c325ea791b52dd99a173d5e20921e83815ebf1e9c8cd9f0f19b14a1c363  AutoPkg-Assets.pkg
12e4fd7ecf0aba14ffb97e5ab30bacf605952b4f508018f06c18ba67ba9ee87a  BridgePatcher-Uninstaller.pkg
ead59da055ff084d7ac8dd7687e8b93edbb0fcb346a1b4131898d984c67a9cd2  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.10 -->
## 4.0.0.2000004.6.0.0.10 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.10) · published 2026-11-29

Recorded 2026-11-29 13:57 EET (UTC+2):

```
2a3d8f349849065978dad7ee80fa680c9e31ee79f532aa4854225ad26f44bfda  AutoPkg-Assets.pkg
93647c659d0598ff780d50f22e83c80c04b8cda180471d306dc4abd143fa1d44  BridgePatcher-Uninstaller.pkg
5724bc17e2467313a7654824e72045a09073c12207f0358849b313033dfa2407  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.9 -->
## 4.0.0.2000004.6.0.0.9 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.9) · published 2026-11-29

Recorded 2026-11-29 01:23 EET (UTC+2):

```
434f0fa1cee3f4c181439f73653171a94cb8b84b88140ce6764aa5eaf86fd915  AutoPkg-Assets.pkg
71a8c3f5281cd885f7f4ed97b2c78a331c8bc60c9bb9931fc4c8650c5daa28f0  BridgePatcher-Uninstaller.pkg
a923a3b7709f220f76791ac8b3cb2e6a038432e7ad9c00d13334446cab22fe25  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.8 -->
## 4.0.0.2000004.6.0.0.8 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.8) · published 2026-11-29

Recorded 2026-11-29 00:58 EET (UTC+2):

```
6667dc14cc03913c8e6c404422672297b87a1124455d48279ac077daf6e04ed8  AutoPkg-Assets.pkg
9b8fad7c04523717224449ca66e8273d4a0ac5e26a13f71fc3e548259148db21  BridgePatcher-Uninstaller.pkg
92cdd07677d4baeacf3a4c0407b191c6e164960de4a34395ce75037fac327f49  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.5.1 -->
## 4.0.0.2000004.5.1

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.5.1) · published 2026-11-29

Recorded 2026-11-29 00:44 EET (UTC+2):

```
7b271bfb12119f063596373f5ba13ce88116e86659f12e0337a17657bc78e57e  AutoPkg-Assets.pkg
293c7d9c057bd7b52aba1f7cd9ca0baf45cd343229e9af35587b96d017e6082c  BridgePatcher-Uninstaller.pkg
297de19329a6da2e712cfd4add3e119ddd854742b6612dfe710d833160115e86  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.7 -->
## 4.0.0.2000004.6.0.0.7 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.7) · published 2026-11-28

Recorded 2026-11-28 12:35 EET (UTC+2):

```
36936d5c96edf7f531914fa02c8b1f11f5f15df702762af674ff5e97cc1e8e8f  AutoPkg-Assets.pkg
02c36a569701f275d444367ad436234cc45a482fde4954d0bb2219e623633a9e  BridgePatcher-Uninstaller.pkg
5516ad8aec9f736ae06c5dc1572bf7982a7881f82a14d11857acd92949ab099d  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.6 -->
## 4.0.0.2000004.6.0.0.6 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.6) · published 2026-11-28

Recorded 2026-11-28 02:54 EET (UTC+2):

```
8d7e2aa3e5241b8f764bf170dad12d8f8ff6f42fe29c5a511f99e88b3f29d09f  AutoPkg-Assets.pkg
73fc181af0ee8538dd835d63d18a0fb8aeb6d629b27c2fbe8a23bf081dbd4e8d  BridgePatcher-Uninstaller.pkg
de4519367fc43d783150fc07d864730a39c1a8dd44b0ece9f2be6eaf3ad126e4  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.5 -->
## 4.0.0.2000004.6.0.0.5 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.5) · published 2026-11-28

Recorded 2026-11-28 02:34 EET (UTC+2):

```
c21b340264f5b4aa01a35a182a9d28f122f3ebc05d90681f3d2704426464d980  AutoPkg-Assets.pkg
26c48b7a709061f540d082eceb054564908286eb9ba074b7dadba718380bcd3e  BridgePatcher-Uninstaller.pkg
834d220954c1c62153e872d341f095acad585bed6f4b51dd0337b16b623d6cac  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.4 -->
## 4.0.0.2000004.6.0.0.4 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.4) · published 2026-11-28

Recorded 2026-11-28 02:11 EET (UTC+2):

```
bb17a1a676f35d6d40553f2e5541333503daffb973a89af74f5bbbc44328143f  AutoPkg-Assets.pkg
5fff3f141347939e4dbddfbebfdbde4de79ab5dd0b7b64b4da2b08f52e6fdfba  BridgePatcher-Uninstaller.pkg
352c4ed10bd76394edc9a47ea6920cb35d058ba4940df336f3f5e9972de532c8  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.3 -->
## 4.0.0.2000004.6.0.0.3 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.3) · published 2026-11-28

Recorded 2026-11-28 01:31 EET (UTC+2):

```
cf739612b3b9154a17d89f5e21f15568986a4863a5eb238a832ea1d2ff306796  AutoPkg-Assets.pkg
145f0b76f8b92b8562e2762fa441b1d78d00cc1e95b5d317846f47af8426c52d  BridgePatcher-Uninstaller.pkg
b0039da5f2b5a944b660e6506b1f0c4706c9c1bacb9cb763732cb03a74ad4a75  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.2 -->
## 4.0.0.2000004.6.0.0.2 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.2) · published 2026-11-28

Recorded 2026-11-28 00:25 EET (UTC+2):

```
9510c7bc56f654e6fd4981ebbb810898b75a2e785ee979252f7c5f1bc22d3982  AutoPkg-Assets.pkg
eaf5919f1c1082f4e770e7bda1029c8c1aa28139ac2adb53f17e19133ad0cebe  BridgePatcher-Uninstaller.pkg
70d416010827ae65040100fc10dc4ab53ed9516e5924763bbf960d441f5cfd7f  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.1 -->
## 4.0.0.2000004.6.0.0.1 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.1) · published 2026-11-27

Recorded 2026-11-27 14:59 EET (UTC+2):

```
6bc1d9706dbb5f38c478898d9e6143db8fdbda2fe3ff4abc44fbfaff1b2e8cf9  AutoPkg-Assets.pkg
85ec01f1dff53345334bdc0a36ce65c84d875dda066eac19316bd4e67f677427  BridgePatcher-Uninstaller.pkg
4c5ba16f32c82ce89e01a854fcafdc0dcedf2c8e22d3726469f56f98f6721db4  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.5 -->
## 4.0.0.2000004.5

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.5) · published 2026-11-26

Recorded 2026-11-27 00:07 EET (UTC+2):

```
0b8aa7213e8d79258cb19951fe0b7b22e7d9946ab4bbdbdd9cd7f6fcac743704  AutoPkg-Assets.pkg
e2fbb1839af89377dab9311c430bafc6121c731b8c69323a9c9fe9d34bc800e6  BridgePatcher-Uninstaller.pkg
c9c05bc27b638e710d34ab7a0ab42f3ff1f222e203df7abb9ad7d50f63b689ec  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.4 -->
## 4.0.0.2000004.4

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.4) · published 2026-11-26

Recorded 2026-11-26 14:58 EET (UTC+2):

```
3e65660c9cfd3fc4423311514098a2f90a5bee1f08452db5b115a8339fef13e8  AutoPkg-Assets.pkg
f7337a369fa189e5ef1a129cb8b975d4744a497677c400ec5028307ca2175f89  BridgePatcher-Uninstaller.pkg
8327f6945dfc6e3c9825048f1670d67485d4f7ff0e160777e6f35995567c7dee  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.3 -->
## 4.0.0.2000004.3

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.3) · published 2026-11-25

Recorded 2026-11-25 11:37 EET (UTC+2):

```
1ca7da50ceeecc85d316a40e7b6192fda1ee8b72e43519f427d3c5c2a96b58c7  AutoPkg-Assets.pkg
8958d255b116cbf115a5d4d4a8077a931db58a117b118495fe977aff45e28411  BridgePatcher-Uninstaller.pkg
f5b60b16db126ca87ce883fc31c7259bd382ecbfeabbd8c87a728455c06aa61d  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.2 -->
## 4.0.0.2000004.2

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.2) · published 2026-11-25

Recorded 2026-11-25 00:35 EET (UTC+2):

```
5887ea4b7ce86bf232ee51e05b95b5f90509d7c41e6b7da67c4bb6f84363ef56  AutoPkg-Assets.pkg
cb1aa72d27dfabc6e833efa627014309265c32c2f41fe4bc835f8a0e0231dd7a  BridgePatcher-Uninstaller.pkg
e91f8f13042e2fef9907b0461350e3b578391ade5809d80572fc135dad58d045  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.1 -->
## 4.0.0.2000004.1

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.1) · published 2026-11-24

Recorded 2026-11-24 23:08 EET (UTC+2):

```
cace7b346a446dcee3eb8c17d9e2332c6a416ff0bbe136a963abe089e2a71d52  AutoPkg-Assets.pkg
0f1e354f0945bba4cd382986fb1ea42de39d2fe535e6d56920616af56bca6ac5  BridgePatcher-Uninstaller.pkg
71cc8ba09dfae45b83c2ac132db5d19280b5df932a5afee2129ec5089428ee78  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.8 -->
## 4.0.0.2000004.0.0.8 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.8) · published 2026-11-23

Recorded 2026-11-24 00:06 EET (UTC+2):

```
ae4cfc4a826475338e7903bf751953ccebbbe95041e4b68ca151a05c60b8a29d  AutoPkg-Assets.pkg
d80ece44d458a8ef5893be692b598c3f666011a13895d48f1c3c1d4914398383  BridgePatcher-Uninstaller.pkg
93fcbc1b38eaaaaef336a4f0daa3032a8e4cdf6ee31a1092dcf9a76e31491e15  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.7 -->
## 4.0.0.2000004.0.0.7 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.7) · published 2026-11-23

Recorded 2026-11-23 01:03 EET (UTC+2):

```
9978d2b8053d7fbedce95869b57034f7e55306fbc09b0888936d2cad392dadca  AutoPkg-Assets.pkg
bec64cc5a8b932773ee6710c169687fc4c96e9df06c761058cc5e6fe1fd2ac5b  BridgePatcher-Uninstaller.pkg
4f00d51a57bc8bb736c684949f99a4ad36e74f1f58739e63c8ceff3cb787353a  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.8.1 -->
## 4.0.0.2000003.8.1

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.8.1) · published 2026-11-23

Recorded 2026-11-23 00:21 EET (UTC+2):

```
c15ebc77a190885fa3190d02ee1b949559493501133efd6bb4e5f9d2118ecb43  AutoPkg-Assets.pkg
1c184e0f143e2058d068dc8180d1fd72919d3d9d96296327867aa512a10986c2  BridgePatcher-Uninstaller.pkg
aab21b5e5be5de2f351879beba6a385433706d1efeeef0750b6f211aa0d24f5c  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.6 -->
## 4.0.0.2000004.0.0.6 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.6) · published 2026-11-22

Recorded 2026-11-22 14:04 EET (UTC+2):

```
637f86c5963733a7a0d7c217bc112eb2a6e84d2484b6bf86b00211c041244045  AutoPkg-Assets.pkg
d8487e29a3e10b94c5a15f6ebc0027ecf199acc2699fddf7a78e901ff1b4da67  BridgePatcher-Uninstaller.pkg
97bdcc15db2d805206c3024e946674760a6d73959fc7fba3806e61f8d922c40c  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.5 -->
## 4.0.0.2000004.0.0.5 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.5) · published 2026-11-22

Recorded 2026-11-22 05:53 EET (UTC+2):

```
162fac73a129ff415f5515a836a1c01a01c6d8be1c099eaa4b7f1e813bd1a1a9  AutoPkg-Assets.pkg
790bdf7fc7eefcfafe3ba53b6671e70d69cee1f7ae2ef8e1730094641bd6e8ed  BridgePatcher-Uninstaller.pkg
4d2f6f80ba691e6fe86ebb6d6109e3f14bfcf2469dd71422f4a0785dee3c4bad  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.4 -->
## 4.0.0.2000004.0.0.4 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.4) · published 2026-11-21

Recorded 2026-11-21 19:02 EET (UTC+2):

```
aa62c9ef064d74734f114ecc9f68f600a7b361f4d4f4f6ba23de9cc6562ed9ed  AutoPkg-Assets.pkg
5f482a4ae7a6bb1676a99de200de5a355f2f8ec85a9db505e5aecb8e212cbe3c  BridgePatcher-Uninstaller.pkg
d8bf2e586e26ad10064c2d850fbefe8df6915ab645cdb1dc863d94c29fe6fb06  BridgePatcher.pkg
```

> [!WARNING]
> Changed after its checksum was first recorded, recorded 2026-11-21 19:19 EET (UTC+2). The first checksum of each file is the one listed above.

```
8afdf1273805ac0cfbe0d48e73b995276794367d79f5dea980c3b3561bbcf760  AutoPkg-Assets.pkg
53e1bbb089ec44af2459e74ad3d8d3f63abf973cd41aae72c7756bf97920515e  BridgePatcher-Uninstaller.pkg
b764105ce893295adc8507495db2a809fca0ab9dcb1fe865c138c699ca81374b  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.8 -->
## 4.0.0.2000003.8

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.8) · published 2026-11-21

Recorded 2026-11-21 18:51 EET (UTC+2):

```
dbf7513866908e98da72d556d027eb9c471c3568e79d7313e91a3e0255f5193f  AutoPkg-Assets.pkg
ff1686bbbef62b328a26a04260813ef06797c08bdc562ad9f6cebe46d53843fd  BridgePatcher-Uninstaller.pkg
d8527e34d99906d857aac03c1372868d431aa95e8273975453fb50887808c710  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.3 -->
## 4.0.0.2000004.0.0.3 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.3) · published 2026-11-21

Recorded 2026-11-21 17:39 EET (UTC+2):

```
72232ac10d1ed720323d211572e662d7af650f2d0690d1753c2dcfea8c47e19b  AutoPkg-Assets.pkg
461c10977767891efd51583ee5517ebbd72bf0ec5bdf496a65e8ee583f9fd152  BridgePatcher-Uninstaller.pkg
f2ab60ceb8f3aca1393cae634b36992f5126b18988a9fba4b83d0b56e4770669  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.2 -->
## 4.0.0.2000004.0.0.2 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.2) · published 2026-11-21

Recorded 2026-11-21 14:36 EET (UTC+2):

```
8e4e23af03b624b3bdcbbfb234491ec5c8711cee30f7a6284b25307d48f2a3c0  AutoPkg-Assets.pkg
d0bb22455ee1c8d58b45ee99653f35604286c60d3376a2a79e3c079622960d38  BridgePatcher-Uninstaller.pkg
5d492fd7ee3a6392aa92f19326dcffd8761523004cdffe66d01bef2e26a34401  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.1 -->
## 4.0.0.2000004.0.0.1 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.1) · published 2026-11-21

Recorded 2026-11-21 13:44 EET (UTC+2):

```
8f4758aeaa6e82c819d0880066faa0bffdfde0d96cf7358e21afd52622db98d6  AutoPkg-Assets.pkg
fd4b2cf0dee4c16ddd66a3cc79ca91caf58610588a763718c1efdd5e06fdfa3d  BridgePatcher-Uninstaller.pkg
8b1b0896c1688a5bfd3e05f8e2fb9b39c78c279110d47fc4ba3a95b85fe0de23  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004 -->
## 4.0.0.2000004 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004) · published 2026-11-20

Recorded 2026-11-21 13:44 EET (UTC+2):

```
11a3ee9285a68a555cce0506ca203ad4c87ac70b1e8707c697e8a702688a914f  AutoPkg-Assets.pkg
40719f88acb929c62f261bdbe4572158a2efe063e147def0ea0ba0914203093d  BridgePatcher-Uninstaller.pkg
f8a7dff22a41c565d86be29fe19bd2e7c9deff1f9925d6c9aceb509381810e63  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.7.1 -->
## 4.0.0.2000003.7.1 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.7.1) · published 2026-11-18

Recorded 2026-11-21 13:44 EET (UTC+2):

```
b15e6a5e818b709b9527e5cd6c97aea37d2d481a14829e352dabd07d438edf0f  AutoPkg-Assets.pkg
1c549dae49e437435a89f48c2722801895a3af3b8456a420c9155ee43d977546  BridgePatcher-Uninstaller.pkg
aea4d3c6a3a4aba4e527257828eb6634cd2ca33341ef8ac96be161cabd95024c  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.7 -->
## 4.0.0.2000003.7

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.7) · published 2026-11-21

Recorded 2026-11-21 13:36 EET (UTC+2):

```
817deb75d34b2a661a46cbf98c78833e3f74463a28ae9fa41cd84824ea8f86e0  AutoPkg-Assets.pkg
44fe8063dce741697670b71ff5792e8a6a4e1d3e90b0852760a25c082b153baa  BridgePatcher-Uninstaller.pkg
0e520ec8f5c3d016ee7108da7cda6316a37ec4a83823e79651e3aaf417be5f47  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.6 -->
## 4.0.0.2000003.6

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.6) · published 2026-11-15

Recorded 2026-11-15 23:57 EET (UTC+2):

```
61218a25ea5361e4fc11383e1409b7bd399d7536c54e908583331f17db4b0edc  AutoPkg-Assets.pkg
a0b4e77ff70aa17c3bb20c50b3d9c33e7fa8684e7d5b90e43371ce86c2d6fe28  BridgePatcher-Uninstaller.pkg
fd939de7e292b51a86684d9b4471b1ee9807f761383b460cc1e2308c686e68da  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.5 -->
## 4.0.0.2000003.5

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.5) · published 2026-11-15

Recorded 2026-11-15 13:55 EET (UTC+2):

```
a4c7b0182e5ed7cd3b375d3fa69bdb789e00e5922171b49f292da0ddbeac4322  AutoPkg-Assets.pkg
a08a20e0c18e8f6ab088ac66ad64812191aaf1f9f9d60c26c8eea93c7bf8eeb9  BridgePatcher-Uninstaller.pkg
05507181ec4b558c59836360f75471e0c24113f4ebd2b79cc5c9b71e2ebbea50  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.4 -->
## 4.0.0.2000003.4

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.4) · published 2026-11-14

Recorded 2026-11-15 00:17 EET (UTC+2):

```
65b11f9c2dcd60975ca158d198c10cc3eb3e4a9e6dbe0fbbebcd07ff722be270  AutoPkg-Assets.pkg
ad064ab2d695786b574c2f490c963939724a8aa5f47ae8d8c3f2fac13106f6b6  BridgePatcher-Uninstaller.pkg
25d34818a9ca7d557e1d8b728c34c419913707a86e1e25dd0c8df398fe429539  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.3 -->
## 4.0.0.2000003.3

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.3) · published 2026-11-14

Recorded 2026-11-15 00:17 EET (UTC+2):

```
84d9ffcea969120f0a6cec5d0dbc755bf0d801d91192b0e3ccb36fe015a74c54  AutoPkg-Assets.pkg
d6c0d88aefdf965df4d35edb4952a117455d8c6727f88ec0d2d9f1f5d7b74572  BridgePatcher-Uninstaller.pkg
0f4e2359bf49c85b6036801cc01d18c6dd8ff55d5361f8d29abeb117fda5a396  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.2 -->
## 4.0.0.2000003.2

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.2) · published 2026-11-13

Recorded 2026-11-15 00:18 EET (UTC+2):

```
35fa9abfbbe77a07df136a84f4dba9932d9c3a5199b6642c24ecd4896223b390  AutoPkg-Assets.pkg
ec0e9f7edb261649ef67612b923e0a16ccf3a2ab27ebfd25f4ae14b2226d8883  BridgePatcher-Uninstaller.pkg
8d7b3ab83db7fce8cae9094ff5a5ecee5be52fd4ae4c852e21e3af1db94009c0  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.1 -->
## 4.0.0.2000003.1

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.1) · published 2026-11-09

Recorded 2026-11-15 00:18 EET (UTC+2):

```
4842b099b339772aadb2f629c26d4d367e7aad35c4f15625356c1ff053e96c6c  AutoPkg-Assets.pkg
beb9ecffb2aeb350e3e4cfff824336d668810c65f4117c629b9114288e3ad347  BridgePatcher-Uninstaller.pkg
f9a67e9b372ca08627f009f93ec706700b971f20fa7e5973845d7b3e2e69867f  BridgePatcher.pkg
```
