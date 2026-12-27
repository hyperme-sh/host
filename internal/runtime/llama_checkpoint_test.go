package runtime

import "testing"

func TestLlamaPublishRunChannelSourceForTestPublications(t *testing.T) {
	source := "0123456789abcdef0123456789abcdef01234567"
	run := llamaPublishRun{
		Title:      "Llama runtime publish",
		HeadBranch: "main",
		HeadSHA:    source,
		Event:      "push",
	}
	if got := run.channelSource("test"); got != source {
		t.Fatalf("channelSource(test) = %q, want %q", got, source)
	}
	if got := run.channelSource("prod"); got != "" {
		t.Fatalf("channelSource(prod) = %q, want empty", got)
	}
	legacy := run
	legacy.Title = "Llama runtime TEST"
	if got := legacy.channelSource("test"); got != source {
		t.Fatalf("legacy channelSource(test) = %q, want %q", got, source)
	}
}
func TestTaggedRuntimeCheckpoint(t *testing.T) {
	source := "0123456789abcdef0123456789abcdef01234567"
	run := llamaPublishRun{Title: "Llama runtime PROD " + source, HeadBranch: "v1.2.3", HeadSHA: source, Event: "workflow_dispatch"}
	if run.channelSource("prod") != source || run.channelSource("test") != "" {
		t.Fatal("tagged production checkpoint must belong only to production")
	}
	run.HeadSHA = "other"
	if run.channelSource("prod") != "" {
		t.Fatal("accepted a different source revision")
	}
}
