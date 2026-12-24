package ipblock

import (
	"os"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"
)

// testdata/block_ip.yaml은 bot-loop/ontology actions/block_ip.yaml의 사본이다.
// CI는 BLOCK_IP_DEFINITION으로 ontology main의 파일을 넘겨 같은 대조를 한 번 더 한다.
func TestMaxTTL_MatchesDefinition(t *testing.T) {
	path := "testdata/block_ip.yaml"
	if p := os.Getenv("BLOCK_IP_DEFINITION"); p != "" {
		path = p
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var def struct {
		ID         string `yaml:"id"`
		Parameters []struct {
			Name string `yaml:"name"`
			Type string `yaml:"type"`
			Max  int64  `yaml:"max"` // duration이면 초
		} `yaml:"parameters"`
	}
	if err := yaml.Unmarshal(raw, &def); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if def.ID != "block_ip" {
		t.Fatalf("%s: id %q, block_ip여야 함", path, def.ID)
	}
	for _, p := range def.Parameters {
		if p.Name != "ttl" {
			continue
		}
		if p.Type != "duration" {
			t.Fatalf("%s: ttl의 type %q, duration이어야 함", path, p.Type)
		}
		if want := time.Duration(p.Max) * time.Second; maxTTL != want {
			t.Fatalf("%s: ttl max는 %s(%d초), maxTTL은 %s", path, want, p.Max, maxTTL)
		}
		return
	}
	t.Fatalf("%s: ttl 파라미터가 없음", path)
}
