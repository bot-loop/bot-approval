// approval-pubkey는 서명 시드에서 공개 키를 계산해 bot-guard `guard.toml`에 넣을 조각으로 출력한다.
// 시드는 파일(-seed-file)이나 환경 변수(-seed-env)로만 받고, 출력에는 공개 키만 나온다.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/bot-loop/bot-approval/signature"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "approval-pubkey:", err)
		os.Exit(2)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("approval-pubkey", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyID := fs.String("key-id", "", "키 이름(guard.toml의 id). 필수")
	seedFile := fs.String("seed-file", "", "시드 파일 경로(권한 0600)")
	seedEnv := fs.String("seed-env", "", "시드를 담은 환경 변수 이름")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*seedFile == "") == (*seedEnv == "") {
		return fmt.Errorf("-seed-file과 -seed-env 중 하나만 지정")
	}
	var (
		seed []byte
		err  error
	)
	if *seedFile != "" {
		seed, err = signature.SeedFromFile(*seedFile)
	} else {
		seed, err = signature.SeedFromEnv(*seedEnv)
	}
	if err != nil {
		return err
	}
	s, err := signature.New(signature.Config{KeyID: *keyID, Seed: seed, MaxTTL: time.Second})
	if err != nil {
		return err
	}
	_, err = fmt.Fprint(stdout, s.GuardConfigKey())
	return err
}
