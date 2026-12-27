package runtime

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

type llamaPublishRun struct {
	ID         int64  `json:"id"`
	Number     int64  `json:"run_number"`
	Title      string `json:"display_title"`
	HeadBranch string `json:"head_branch"`
	HeadSHA    string `json:"head_sha"`
	Event      string `json:"event"`
}

func (r llamaPublishRun) channelSource(channel string) string {
	if r.HeadBranch != "main" && (channel != "prod" || !llamaVersion.MatchString(r.HeadBranch)) {
		return ""
	}
	if channel == "test" && (r.Title == "Llama runtime publish" || r.Title == "Llama runtime TEST") &&
		(r.Event == "push" || r.Event == "workflow_dispatch") {
		return r.HeadSHA
	}
	if channel == "prod" && r.Event == "workflow_dispatch" {
		if source, ok := strings.CutPrefix(r.Title, "Llama runtime PROD "); ok && (r.HeadBranch == "main" || source == r.HeadSHA) {
			return source
		}
	}
	return ""
}

// GitHub Actions records completed publication steps independently of Git refs
// and registry tags. The newest checkpoint anchors admission even on first use.
func checkLlamaCheckpoint(ctx context.Context, client *http.Client, base, channel, source string, number int64) error {
	const pageSize = 20
	const accept = "application/vnd.github+json"
	workflow := "llama-runtime.yml"
	if channel == "prod" {
		workflow = "llama-runtime-promote.yml"
	}
	for page := 1; ; page++ {
		var list struct {
			Runs []llamaPublishRun `json:"workflow_runs"`
		}
		// Filter the branch locally. GitHub caps filtered searches at 1,000 runs.
		url := fmt.Sprintf("%s/workflows/%s/runs?per_page=%d&page=%d", base, workflow, pageSize, page)
		if err := readLlamaJSON(ctx, client, url, accept, &list); err != nil {
			return err
		}
		for _, run := range list.Runs {
			if run.Number < number {
				return errors.New("llama runtime publication checkpoint is unavailable")
			}
			recordedSource := run.channelSource(channel)
			if !fullSourceRevision.MatchString(recordedSource) {
				continue
			}
			published, err := llamaCheckpointCompleted(ctx, client, base, channel, run.ID)
			if err != nil {
				return err
			}
			if published {
				if run.Number != number || recordedSource != source {
					return errors.New("llama runtime pointer does not match the latest publication checkpoint")
				}
				return nil
			}
		}
		if len(list.Runs) < pageSize {
			return errors.New("llama runtime publication checkpoint is unavailable")
		}
	}
}

func llamaCheckpointCompleted(ctx context.Context, client *http.Client, base, channel string, id int64) (bool, error) {
	const pageSize = 100
	stepName := "Record " + strings.ToUpper(channel) + " channel checkpoint"
	for page := 1; ; page++ {
		var list struct {
			Jobs []struct {
				Steps []struct {
					Name       string `json:"name"`
					Conclusion string `json:"conclusion"`
				} `json:"steps"`
			} `json:"jobs"`
		}
		// A rerun can still be in progress even though an earlier attempt
		// published this run's channel. GitHub retains all attempts here.
		url := fmt.Sprintf("%s/runs/%d/jobs?filter=all&per_page=%d&page=%d", base, id, pageSize, page)
		if err := readLlamaJSON(ctx, client, url, "application/vnd.github+json", &list); err != nil {
			return false, err
		}
		for _, job := range list.Jobs {
			for _, step := range job.Steps {
				if step.Name == stepName && step.Conclusion == "success" {
					return true, nil
				}
			}
		}
		if len(list.Jobs) < pageSize {
			return false, nil
		}
	}
}
