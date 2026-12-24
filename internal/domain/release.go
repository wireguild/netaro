package domain

// Docker stores expose either the OCI index or the image config ID.
// Both digests must come from the same verified release archive.
type releaseImage struct {
	Index  string
	Config string
}

// ReleaseImages lists the verified OCI digests by platform.
//
//nolint:gochecknoglobals // Shared read-only registry of supported builds and protocols.
var ReleaseImages = map[string]map[string]releaseImage{
	"amd64": {
		ProxyImage: {Index: "sha256:8db27a4fb8a1a858ceaa8a60f29477d5bca7f1a68ebb193fc5707766b9fa14a1", Config: "sha256:ebab83e010972f0ab3096aa47ab55cc0c2132268bf122bf0d9fcca4c3e8c5030"},
		PkiImage:   {Index: "sha256:e74f41e51894f727b7995731e573df4dd0e4da98cd05400d7ed6d3d1f2060a2f", Config: "sha256:a21ff848965cb2b2b19e12324abb38dbcbeb157251a08c9b3dcd95cedf00ee04"},
		AwgImage:   {Index: "sha256:6b693e44e84d8ed9eb6ada0efb1cb830a7deae2e21d24c51a8c68aa0f58c7323", Config: "sha256:eea2d5b85a7fdb8b0f0d529656ded947e5daada2035938e3361b542807cbd953"},
		ExitImage:  {Index: "sha256:b4369363bd2d50c63356267e31a42f8fe89ce846ba21e550a8b8e02ede35b33c", Config: "sha256:545dda0731cc704dd084758732aed64d465d69379dc7d5f49fc1b436eb6d5bc1"},
	},
	"arm64": {
		AwgImage:   {Index: "sha256:02d2d24ad95420fc598b4119c754983473665a7cdae24bf4706ae267e4e6677f", Config: "sha256:e75ba1cd5a3f29279c7cc22fcd10009d4731b12a22a19ac107e4263882273b72"},
		ProxyImage: {Index: "sha256:89889c617c121400c07bd679b1b2ab3d929d189e05ccdbea25f44e397ec6a80d", Config: "sha256:d0f9b939db8525a9a6733ee250c32394c32fb3caae05345b9444e8add348995a"},
		PkiImage:   {Index: "sha256:3b7cabdf2af5d9dba3a934d19c77608f8a7da9cc2cd1b33b20b9b75c76a5bfff", Config: "sha256:f5d36f723cf14aabefbc1bbc06c2f5b049550bb18b4dbf2ba2322b48879a94b9"},
		ExitImage:  {Index: "sha256:544bfbe84c240c7f0a7d5db7e73929dcaac94349d056fff11ff4814cc8c6de35", Config: "sha256:567cac0b739db3954df48a55d5b86aa205c46fd1acd1141f08e10230fd4b65ad"},
	},
}
