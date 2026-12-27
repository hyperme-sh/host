package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FyberLabs/hypermesh-host/internal/api"
	"github.com/FyberLabs/hypermesh-host/internal/pathb"
	"github.com/FyberLabs/hypermesh-host/internal/runtime"
)

const certTestPin = "example.invalid/selected-runtime@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func certFixture(t *testing.T, status int) (*Agent, api.Job, *[][]string) {
	t.Helper()
	dir := t.TempDir()
	uptime := filepath.Join(dir, "uptime")
	if err := os.WriteFile(uptime, []byte("1 1\n"), 0600); err != nil { t.Fatal(err) }
	a := newTestAgent(t, "http://127.0.0.1:1", dir, uptime, "", "")
	a.state.DeviceID = testDevice
	a.client.DeviceSecret = testSecret
	gguf, hash := writeTestGGUF(t, dir)
	a.cfg.GGUFPath = gguf
	job := api.Job{JobID:testJob, Kind:api.KindCompactCert, DeviceID:testDevice,
		SuiteID:"pack-v1", CatalogID:"different-catalog", ImageRef:certTestPin,
		FileHash:hash, Runtime:"nvidia", Backend:"cuda-jetson"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct { Model string `json:"model"` }
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Model != job.CatalogID {
			t.Error("probe did not use selected catalog alias")
		}
		if status != http.StatusOK { w.WriteHeader(status); return }
		time.Sleep(3*time.Millisecond)
		writeJSON(w, 200, map[string]any{
			"choices": []map[string]any{{"message":map[string]string{"content":"ready"}}},
			"usage":map[string]int{"completion_tokens":4},
		})
	}))
	t.Cleanup(server.Close)
	a.certEndpoint = server.URL
	a.pathb.Endpoint = "http://unrelated.invalid/v1/chat/completions"
	// Successful HTTP fixtures need scheduling headroom under race-enabled CI.
 // The failure test keeps a short deadline so it still exercises timeout cleanup.
 a.certReadyWait = 2*time.Second
 if status != http.StatusOK { a.certReadyWait = 20*time.Millisecond }
	a.inspectCatalog = func(context.Context,string)string { t.Error("mutable image lookup"); return "" }
	calls := new([][]string)
	a.runtime = &runtime.NVIDIA{Run:func(_ context.Context,_ string,args ...string)([]byte,error) {
		*calls = append(*calls, append([]string{},args...))
		return []byte("cert-container"),nil
	}}
	return a,job,calls
}

func TestCertRunsOnlyRequestedPinsAndCleansBeforeReturning(t *testing.T) {
	for _,kind := range []api.JobKind{api.KindCompactCert,api.KindPathB} {
		t.Run(string(kind),func(t *testing.T) {
			a,job,calls := certFixture(t,200)
			job.Kind=kind
			got:=a.runJob(context.Background(),job)
			if !got.Passed || !got.Measured || !got.WorkloadVerified || got.DecodeTokS<=0 {t.Fatalf("%+v",got)}
			if a.localLease()!=nil {t.Fatal("cert became a lease")}
			joined:=""
			for _,args:=range *calls {joined+=strings.Join(args," ")+"\n"}
			for _,part:=range []string{"pull "+certTestPin,"127.0.0.1:8080:8080",job.CatalogID,"stop cert-container","rm hypermesh-cert-bench-"} {
				if !strings.Contains(joined,part){t.Fatalf("missing %q in %s",part,joined)}
			}
			if got.ImageHash==certTestPin || got.ImageHash==job.FileHash {t.Fatal("OS image hash changed meaning")}
		})
	}
}

func TestCatalogSoakPostsMeasuredGGUFHash(t *testing.T) {
	a, job, _ := certFixture(t, 200)
	job.Kind = api.KindPathB
	outcome := a.runJob(context.Background(), job)
	result := jobResultBody(job.Kind, outcome)
	if !result.Passed || result.ImageHash != job.FileHash || result.ImageHash == outcome.ImageHash {
		t.Fatalf("soak result %v, telemetry hash %s", result, outcome.ImageHash)
	}
}

func TestCertRejectsUnpinnedOrBusyWorkBeforeDocker(t *testing.T) {
	cases:=[]struct{name string; change func(*Agent,*api.Job)}{
		{"private context override",func(a *Agent,j *api.Job){j.SourceRef=privateModelPrefix+"revision";j.CertificationContextTokens=512}},
        {"invalid context",func(a *Agent,j *api.Job){j.CertificationContextTokens=511}},
        {"oversized context",func(a *Agent,j *api.Job){j.CertificationContextTokens=131073}},
        {"conflicting context",func(a *Agent,j *api.Job){j.CertificationContextTokens=512;a.certContextTokens=1024}},
        {"missing image",func(a *Agent,j *api.Job){j.ImageRef=""}},
		{"tag",func(a *Agent,j *api.Job){j.ImageRef="example.invalid/model:latest"}},
		{"truncated digest",func(a *Agent,j *api.Job){j.ImageRef="example.invalid/model@sha256:a"}},
		{"missing model pin",func(a *Agent,j *api.Job){j.FileHash=""}},
		{"wrong model",func(a *Agent,j *api.Job){j.FileHash="sha256:"+strings.Repeat("b",64)}},
		{"missing catalog",func(a *Agent,j *api.Job){j.CatalogID=""}},
		{"unknown suite",func(a *Agent,j *api.Job){j.SuiteID="unknown"}},
		{"missing job",func(a *Agent,j *api.Job){j.JobID=""}},
		{"missing runtime",func(a *Agent,j *api.Job){j.Runtime=""}},
		{"unsupported backend",func(a *Agent,j *api.Job){j.Backend="unknown-backend"}},
		{"live lease",func(a *Agent,j *api.Job){a.setLease(&runtime.Handle{LeaseID:"busy"})}},
		{"missing file",func(a *Agent,j *api.Job){a.cfg.GGUFPath=filepath.Join(a.cfg.StateDir,"absent")}},
	}
	for _,tc:=range cases {t.Run(tc.name,func(t *testing.T){
		a,job,calls:=certFixture(t,200);tc.change(a,&job)
		got:=a.runJob(context.Background(),job)
		if got.Passed||got.Measured||got.WorkloadVerified||len(*calls)!=0{t.Fatalf("got %+v calls=%v",got,*calls)}
	})}
}

func TestCertFailedReadinessStillCleansAndCannotScore(t *testing.T) {
	a,job,calls:=certFixture(t,503)
	got:=a.runJob(context.Background(),job)
	if got.Passed||got.WorkloadVerified||got.Measured{t.Fatalf("%+v",got)}
	if last:=(*calls)[len(*calls)-1];last[0]!="rm"{t.Fatalf("cleanup missing: %v",*calls)}
}

func TestCertCleanupFailureInvalidatesMeasuredSuccess(t *testing.T) {
	a,job,_:=certFixture(t,200)
	base:=a.runtime.Run
	a.runtime.Run=func(ctx context.Context,name string,args ...string)([]byte,error){
		if args[0]=="stop"{return nil,errors.New("stop failed")}
		return base(ctx,name,args...)
	}
	got:=a.runJob(context.Background(),job)
	if got.Passed||got.Measured||got.WorkloadVerified||!strings.Contains(got.Reason,"cleanup failed"){t.Fatalf("%+v",got)}
}

func TestCertModelMutationInvalidatesSample(t *testing.T) {
	a,job,_:=certFixture(t,200)
	base:=a.runtime.Run
	a.runtime.Run=func(ctx context.Context,name string,args ...string)([]byte,error){
		if args[0]=="run"{if err:=os.WriteFile(a.cfg.GGUFPath,[]byte("changed"),0600);err!=nil{t.Fatal(err)}}
		return base(ctx,name,args...)
	}
	got:=a.runJob(context.Background(),job)
	if got.Passed||got.Measured||got.WorkloadVerified{t.Fatalf("%+v",got)}
}

func TestCertScoresOnlyExecutedCatalogAndRequiresAcceptance(t *testing.T) {
	for _,status:=range []int{200,503} {t.Run(http.StatusText(status),func(t *testing.T){
		a,job,calls:=certFixture(t,200)
		var mu sync.Mutex
		var scores []api.ScorecardReport
		var passed bool
		mux:=http.NewServeMux()
		mux.HandleFunc(api.PathJobs,func(w http.ResponseWriter,r *http.Request){writeJSON(w,200,job)})
		mux.HandleFunc(api.PathScorecard,func(w http.ResponseWriter,r *http.Request){
			var score api.ScorecardReport
			if err:=json.NewDecoder(r.Body).Decode(&score);err!=nil{t.Error(err)}
			mu.Lock();scores=append(scores,score);mu.Unlock()
			w.WriteHeader(status)
		})
		mux.HandleFunc("/api/v1/hypermesh/agent/jobs/"+testJob+"/result",func(w http.ResponseWriter,r *http.Request){
			var body api.JobResultRequest
			if err:=json.NewDecoder(r.Body).Decode(&body);err!=nil{t.Error(err)}
			mu.Lock();passed=body.Passed;mu.Unlock()
			w.WriteHeader(200)
		})
		server:=httptest.NewServer(mux);defer server.Close()
		a.client.BaseURL=server.URL
		if err:=a.pullAndRun(context.Background());err!=nil{t.Fatal(err)}
		mu.Lock();defer mu.Unlock()
		if len(scores)!=1||scores[0].CatalogID!=job.CatalogID||scores[0].ImageRef!=certTestPin||scores[0].SampleMs<1 {t.Fatalf("scores %+v",scores)}
		if passed!=(status==200){t.Fatalf("passed=%v status=%d",passed,status)}
		if (*calls)[len(*calls)-1][0]!="rm"{t.Fatal("cleanup incomplete")}
	})}
}

func TestSustainedCertificationAcceptsApprovedRuntimeTag(t *testing.T) {
	t.Setenv("HYPERMESH_RUNTIME_IMAGE_REPOSITORIES", `["ghcr.io/hyperme-sh/llama-runtime"]`)
	a, job, _ := certFixture(t, 200)
	job.Kind = api.KindPathB
	job.SuiteID = pathb.SustainedDecodeProtocol
	job.MeasurementProtocol = pathb.SustainedDecodeProtocol
	job.CertificationContextTokens = 512
	job.ImageRef = "ghcr.io/hyperme-sh/llama-runtime:test"
	imageID := "sha256:" + strings.Repeat("b", 64)
	containerID := strings.Repeat("c", 64)
	source := strings.Repeat("d", 40)
	baseRun := a.runtime.Run
	inspectionCount := 0
	a.runtime.VerifyWorkloadImage = func(_ context.Context, gotRef, gotID, gotSource string) error {
		if gotRef != job.ImageRef || gotID != imageID || gotSource != source {
			t.Fatalf("verified unexpected image or source: %q %q", gotID, gotSource)
		}
		return nil
	}
	a.runtime.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch args[0] {
		case "create":
			return []byte(containerID), nil
		case "container":
			if strings.Join(args, " ") == "container inspect --format {{.Image}} "+containerID {
				inspectionCount++
				return []byte(imageID + "\n"), nil
			}
		case "image":
			return []byte("linux/"+goruntime.GOARCH+"|cuda-jetson|"+source), nil
		}
		return baseRun(ctx, name, args...)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/props":
			w.Write([]byte(`{"default_generation_settings":{"n_ctx":512},"total_slots":1}`))
		case "/tokenize":
			w.Write([]byte(`{"tokens":[123]}`))
		case "/completion":
			var req map[string]any
			json.NewDecoder(r.Body).Decode(&req)
			if req["n_predict"] == float64(16) {
				time.Sleep(2 * time.Millisecond)
				w.Write([]byte(`{"tokens_evaluated":496,"tokens_predicted":16,"truncated":false,"stop":true,"stop_type":"limit","generation_settings":{"n_ctx":512}}`))
			} else {
				w.Write([]byte(`{"tokens_predicted":64,"stop":true,"stop_type":"limit","timings":{"predicted_n":64,"predicted_ms":6400}}`))
			}
		default:
			w.Write([]byte(`{"choices":[{"message":{"content":"ready"}}],"usage":{"completion_tokens":1}}`))
		}
	}))
	defer server.Close()
	a.certEndpoint = server.URL
	got := a.runJob(context.Background(), job)
	if !got.Passed || !got.WorkloadVerified || got.Measurement == nil || got.Measurement.ImageRef != job.ImageRef ||
		got.Measurement.RuntimeImageID != imageID {
		t.Fatalf("tag-based sustained cert %+v", got)
	}
	if inspectionCount != 2 {
		t.Fatalf("expected image inspection before start and in the measurement, got %d", inspectionCount)
	}
}

func TestCertHashHonorsCancellation(t *testing.T) {
	a,_,_:=certFixture(t,200)
	ctx,cancel:=context.WithCancel(context.Background());cancel()
	if _,err:=certFileHash(ctx,a.cfg.GGUFPath);err==nil{t.Fatal("cancelled hash accepted")}
}

func TestCertEgressObservationPrecedesCleanup(t *testing.T) {
	a,job,_:=certFixture(t,200)
	job.Kind=api.KindPathB
	alive,observed:=false,false
	base:=a.runtime.Run
	a.runtime.Run=func(ctx context.Context,name string,args ...string)([]byte,error){
		if args[0]=="run"{alive=true}
		if args[0]=="stop"{if !observed{t.Error("cleanup preceded observation")};alive=false}
		return base(ctx,name,args...)
	}
	a.dockerRun=func(context.Context,...string)([]byte,error){
		if !alive{t.Error("observed an absent certification container")}
		return []byte(`[{"Internal":true,"Containers":{"cert-container":{"Name":"hypermesh-cert-bench","IPv4Address":"172.30.0.2/24"}}}]`),nil
	}
	a.egressSample=func(context.Context)([]string,bool){
		observed=true
		return []string{"172.30.0.2:1234 8.8.8.8:443"},true
	}
	got:=a.runJob(context.Background(),job)
	if !observed||alive||got.EgressOk==nil||*got.EgressOk||got.EgressReason!=runtime.EgressUnexpected{
		t.Fatalf("observation lost: alive=%v observed=%v result=%+v",alive,observed,got)
	}
}

func TestCertEmptySuiteUsesThinV1Identity(t *testing.T) {
	a,job,_:=certFixture(t,200)
	job.SuiteID=""
	got:=a.runJob(context.Background(),job)
	if !got.Passed||got.Reason!="thin-v1"||certSuite(job.SuiteID)!="thin-v1"{t.Fatalf("%+v",got)}
}

func TestCertEndpointResolutionFailureStillCleansTemporaryContainer(t *testing.T) {
	a, job, calls := certFixture(t, 200)
	a.certEndpoint = ""
	// The fixture returns invalid inspection JSON; no address may be guessed.
	got := a.runJob(context.Background(), job)
	if got.Passed || !strings.Contains(got.Reason, "container is not running") {
		t.Fatalf("%+v", got)
	}
	joined := ""
	for _, args := range *calls {
		joined += strings.Join(args, " ") + "\n"
	}
	for _, part := range []string{"inspect --format {{json .}} cert-container", "stop cert-container", "rm hypermesh-cert-bench-"} {
		if !strings.Contains(joined, part) {
			t.Fatalf("missing %q in %s", part, joined)
		}
	}
}
