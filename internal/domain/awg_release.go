package domain

// Agent-only AWG images, in addition to the source kit in release.go.
func agentAWG(arch string) releaseImage {
	switch arch {
	case "arm64":
		return releaseImage{
			Index:  "sha256:a94df53df9ba38495a4936c1cdd6ffa4432a92ef56e47f4a13cb77206667541c",
			Config: "sha256:22c6dff13476a947f45da3e88686bb41bf7f2d04eb35d9a88ac9ac913e0730fa",
		}
	case "amd64":
		return releaseImage{
			Index:  "sha256:3e3669860ce1ac6f42204d5728e9660ecf5d1c12db78fb162c1f2676247cae65",
			Config: "sha256:6a5f4977b0051d8d7081b91b6ddcce4b09536408db7900a8e3f4a8076c41f0d3",
		}
	default:
		return releaseImage{}
	}
}
