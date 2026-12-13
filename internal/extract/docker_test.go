package extract

import "testing"

func TestDockerImageArgument(t *testing.T) {
	for _, tc := range []struct{ args, want string }{
		{"--rm -e API=${{ parameters.proxy_api_base }} acme/proxy:2", "acme/proxy:2"},
		{"--device /dev/kvm --net host acme/runner:3", "acme/runner:3"},
		{"--label 'message=not an image' --platform linux/arm64 -it acme/dev", "acme/dev"},
		{"--network=host --rm --name \"build container\" redis:7", "redis:7"},
		{"--rm ${{ parameters.image }}", "${{ parameters.image }}"},
		{"-e PRIVATE='first second' -- ${{ env.IMAGE }}", "$IMAGE"},
		{"--env TOKEN=private --unknown private/image acme/stable", ""},
		{"--rm --name", ""},
		{"--rm acme/worker --network host", "acme/worker"},
	} {
		got := serviceSteps(nil, At{}, "docker run "+tc.args, "")
		if len(got) != 1 || got[0].Name != tc.want {
			t.Errorf("%s: got %+v want %q", tc.args, got, tc.want)
		}
	}
}
