// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/abundo/portitor/internal/datastore"
	"github.com/abundo/portitor/internal/schema"
)

// memory is a backend in memory: a commit is what runs.
type memory struct {
	current, running *datastore.Tree
	commits          int
}

func (m *memory) Initial(context.Context) (*datastore.Tree, error) { return m.current.Clone(), nil }
func (m *memory) Running(context.Context) (*datastore.Tree, error) { return m.running.Clone(), nil }
func (m *memory) Commit(_ context.Context, t *datastore.Tree, o datastore.CommitOptions) (string, error) {
	if o.Validate {
		return "valid", nil
	}
	m.current, m.running = t.Clone(), t.Clone()
	m.commits++
	return "committed", nil
}

type allowAll struct{}

func (allowAll) CanRead(datastore.Path) bool  { return true }
func (allowAll) CanWrite(datastore.Path) bool { return true }

func newTest(t *testing.T) (*Session, *bytes.Buffer, *memory) {
	t.Helper()
	root := schema.MustLoad()
	m := &memory{current: datastore.New(root), running: datastore.New(root)}
	env := &Env{Store: datastore.NewStore(root, m, ""), Schema: root, User: "admin", Access: allowAll{}}
	var out bytes.Buffer
	return NewSession(env, &out), &out, m
}

func run(t *testing.T, s *Session, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if err := s.Exec(context.Background(), l); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
	}
}

func TestEditAndCommit(t *testing.T) {
	s, out, m := newTest(t)
	if err := s.Exec(context.Background(), "virtual-firewall host interface wan0 mtu 1500"); err == nil {
		t.Error("a change in running mode")
	}
	run(t, s,
		"configure",
		"virtual-firewall host interface wan0",
		"type vlan",
		"vlan-id 7",
		"addresses [ 192.0.2.1/24 2001:db8::1/64 ]",
		"exit all",
		"/ virtual-firewall host interface lan0 mtu 9000",
		"virtual-firewall host interface lan0 addresses 10.0.0.1/24",
	)
	if got := s.Prompt(); got != "--{ candidate shared default }--[  ]--" {
		t.Errorf("prompt %q", got)
	}
	out.Reset()
	run(t, s, "diff")
	for _, want := range []string{"+     virtual-firewall host {", "+         interface wan0 {", "+             vlan-id 7"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("diff lacks %q:\n%s", want, out.String())
		}
	}
	run(t, s, "commit now")
	if m.commits != 1 || s.candidate {
		t.Fatalf("commits %d, candidate mode %v", m.commits, s.candidate)
	}
	out.Reset()
	run(t, s, "info virtual-firewall host interface wan0")
	if want := "type vlan\nvlan-id 7\naddresses [ 192.0.2.1/24 2001:db8::1/64 ]\n"; out.String() != want {
		t.Errorf("info:\n%s", out.String())
	}
}

func TestPasteInfo(t *testing.T) {
	s, out, _ := newTest(t)
	run(t, s, "configure",
		"virtual-firewall host interface wan0 description \"the uplink\"",
		"virtual-firewall host firewall rules rule 7 chain input",
		"virtual-firewall host firewall rules rule 7 in-interfaces [ wan0 ]",
	)
	out.Reset()
	run(t, s, "info")
	text := out.String()
	// Into an empty candidate, the text makes the same configuration.
	s2, out2, _ := newTest(t)
	run(t, s2, "configure")
	for _, l := range strings.Split(text, "\n") {
		run(t, s2, l)
	}
	run(t, s2, "info")
	if out2.String() != text {
		t.Errorf("pasted:\n%s\nwant:\n%s", out2.String(), text)
	}
	if len(s2.cwd) != 0 {
		t.Errorf("context after the paste: %v", s2.cwd)
	}
}

func TestRenameAndDelete(t *testing.T) {
	s, out, _ := newTest(t)
	run(t, s, "configure",
		"virtual-firewall host interface wan0 type physical",
		"virtual-firewall host routing static route default next-hop 192.0.2.1 interface wan0",
		"virtual-firewall host interface wan0",
		"rename / virtual-firewall host interface wan0 to uplink",
	)
	if s.cwd.CLI() != "virtual-firewall host interface uplink" {
		t.Errorf("context %q", s.cwd.CLI())
	}
	out.Reset()
	run(t, s, "info / virtual-firewall host routing static route default next-hop 192.0.2.1 interface")
	if out.String() != "interface uplink\n" {
		t.Errorf("route after rename: %q", out.String())
	}
	out.Reset()
	run(t, s, "delete / virtual-firewall host interface uplink")
	if !strings.Contains(out.String(), "virtual-firewall host routing static route default next-hop 192.0.2.1 interface") {
		t.Errorf("no warning: %q", out.String())
	}
	if err := s.Exec(context.Background(), "commit stay"); err == nil || !strings.Contains(err.Error(), "doesn't name a interface") {
		t.Errorf("commit of a dangling reference: %v", err)
	}
}

func TestSuggest(t *testing.T) {
	s, _, _ := newTest(t)
	run(t, s, "configure", "virtual-firewall host interface wan0 type physical")
	ctx := context.Background()
	if line, _ := s.Complete(ctx, "virtual-firewall host inter"); line != "virtual-firewall host interface" {
		t.Errorf("complete: %q", line)
	}
	if line, _ := s.Complete(ctx, "virtual-firewall host interface w"); line != "virtual-firewall host interface wan0 " {
		t.Errorf("complete key: %q", line)
	}
	if line, _ := s.Complete(ctx, "virtual-firewall host interface wan0 ty"); line != "virtual-firewall host interface wan0 type " {
		t.Errorf("complete leaf: %q", line)
	}
	_, items := s.Suggest(ctx, "virtual-firewall host interface wan0 type ")
	var words []string
	for _, it := range items {
		words = append(words, it.Word)
	}
	if !strings.Contains(strings.Join(words, " "), "physical vlan bridge") {
		t.Errorf("kind values: %v", words)
	}
	_, items = s.Suggest(ctx, "virtual-firewall host routing static route default next-hop 192.0.2.1 interface ")
	found := false
	for _, it := range items {
		found = found || it.Word == "wan0"
	}
	if !found {
		t.Errorf("leafref values: %v", items)
	}
	if line, _ := s.Complete(ctx, "commi"); line != "commit " {
		t.Errorf("command: %q", line)
	}
}

func TestScript(t *testing.T) {
	root := schema.MustLoad()
	m := &memory{current: datastore.New(root), running: datastore.New(root)}
	env := &Env{Store: datastore.NewStore(root, m, ""), Schema: root, User: "admin", Access: allowAll{}}
	var out bytes.Buffer
	err := RunScript(context.Background(), env, strings.NewReader(splitCommands(`configure; virtual-firewall host description "a; b"; commit now`)), &out)
	if err != nil || m.commits != 1 {
		t.Fatalf("script: %v (%d commits)", err, m.commits)
	}
	if got := m.running.Root.Entry("virtual-firewall", []string{"host"}).Leaves["description"]; got != "a; b" {
		t.Errorf("description %q", got)
	}
}

func TestSSH(t *testing.T) {
	root := schema.MustLoad()
	m := &memory{current: datastore.New(root), running: datastore.New(root)}
	env := &Env{Store: datastore.NewStore(root, m, ""), Schema: root, User: "admin", Access: allowAll{}}
	key, err := LoadHostKey(t.TempDir() + "/key")
	if err != nil {
		t.Fatal(err)
	}
	srv := &SSHServer{HostKey: key, Login: func(_ context.Context, _ net.Addr, user, pw, code string) (*Env, bool, error) {
		if user != "admin" || pw != "pw" {
			return nil, false, errors.New("wrong")
		}
		if code == "" {
			return nil, true, nil
		}
		if code != "123456" {
			return nil, false, errors.New("wrong code")
		}
		return env, false, nil
	}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.serve(ctx, ln, srv.config(ctx))
	dial := func(code string) (*ssh.Client, error) {
		return ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
			User:            "admin",
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
				if strings.HasPrefix(qs[0], "Password") {
					return []string{"pw"}, nil
				}
				return []string{code}, nil
			})},
		})
	}
	if _, err := dial("000000"); err == nil {
		t.Fatal("a wrong code logged in")
	}
	c, err := dial("123456")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.CombinedOutput("configure; virtual-firewall host description ssh; commit now; info virtual-firewall host")
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !strings.Contains(string(out), "description ssh") || m.commits != 1 {
		t.Errorf("exec: %s", out)
	}
}

// pipeRW is a terminal's two ends in memory.
type pipeRW struct {
	io.Reader
	io.Writer
}

func TestTerminal(t *testing.T) {
	root := schema.MustLoad()
	m := &memory{current: datastore.New(root), running: datastore.New(root)}
	env := &Env{Store: datastore.NewStore(root, m, ""), Schema: root, User: "admin", Access: allowAll{}}
	in, keys := io.Pipe()
	var out syncBuffer
	tm := NewTerminal(env, pipeRW{in, &out})
	done := make(chan error, 1)
	go func() { done <- tm.Run(context.Background()) }()
	// Tab completes "configu" to "configure ", ? lists the modes, then the line runs.
	for _, k := range []string{"configu\t", "?", "candidate\r", "virt\t", "host description x\r", "exit\r"} {
		if _, err := keys.Write([]byte(k)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	keys.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the terminal hangs")
	}
	got := out.String()
	for _, want := range []string{"configure ", "edit the shared candidate", "candidate shared default", "virtual-firewall "} {
		if !strings.Contains(got, want) {
			t.Errorf("terminal output lacks %q:\n%s", want, got)
		}
	}
	if m.current.Root.Entry("virtual-firewall", []string{"host"}) != nil {
		t.Error("an uncommitted edit reached the configuration")
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// show config is info, its options, paths and completion included.
func TestShowConfig(t *testing.T) {
	s, out, _ := newTest(t)
	run(t, s, "configure", "virtual-firewall host interface wan0 mtu 1400", "exit all")
	for _, args := range []string{"", " flat", " json", " from running", " from candidate detail",
		" virtual-firewall host interface wan0", " flat virtual-firewall host interface", " | grep mtu"} {
		out.Reset()
		run(t, s, "info"+args)
		want := out.String()
		for _, show := range []string{"show config", "sh conf"} {
			out.Reset()
			run(t, s, show+args)
			if out.String() != want {
				t.Errorf("%s%s:\n%s\nwant:\n%s", show, args, out.String(), want)
			}
		}
	}
	for _, args := range []string{" ", " from ", " flat ", " virtual-firewall ", " virtual-firewall host int"} {
		_, want := s.Suggest(context.Background(), "info"+args)
		_, got := s.Suggest(context.Background(), "show config"+args)
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("show config%s offers %v, info %v", args, got, want)
		}
	}
}

// An entry that doesn't exist is an error; an empty container or list is not.
func TestInfoMissing(t *testing.T) {
	s, out, _ := newTest(t)
	run(t, s, "configure", "virtual-firewall host interface wan0 mtu 1400", "exit all")
	for _, c := range []struct{ args, want string }{
		{"virtual-firewall host interface nosuch", "virtual-firewall host interface nosuch is not in the candidate"},
		{"flat virtual-firewall host interface nosuch mtu", "virtual-firewall host interface nosuch is not in the candidate"},
		{"virtual-firewall nosuch interface", "virtual-firewall nosuch is not in the candidate"},
		{"from running virtual-firewall nosuch ntp", "virtual-firewall nosuch is not in the running configuration"},
	} {
		for _, cmd := range []string{"info ", "show config "} {
			err := s.Exec(context.Background(), cmd+c.args)
			if err == nil || err.Error() != c.want {
				t.Errorf("%s%s: %v, want %s", cmd, c.args, err, c.want)
			}
		}
	}
	out.Reset()
	run(t, s, "info virtual-firewall host ntp", "info virtual-firewall host interface-zone", "info virtual-firewall host interface wan0 description")
	if out.String() != "" {
		t.Errorf("empty ones show %q", out)
	}
}

// show takes its reports and config, info the tree: version is under system.
func TestShowWords(t *testing.T) {
	s, _, _ := newTest(t)
	if err := s.Exec(context.Background(), "info version"); err == nil {
		t.Error("info version at the root works")
	}
	run(t, s, "configure", "virtual-firewall host interface wan0", "info", "exit all")
	if err := s.Exec(context.Background(), "show instance"); err == nil {
		t.Error("show takes a path")
	}
	_, items := s.Suggest(context.Background(), "show ")
	var have []string
	for _, it := range items {
		have = append(have, it.Word)
	}
	if !slices.Equal(have, []string{"config", "interface", "deployments", "api"}) {
		t.Errorf("show offers %v", have)
	}
	_, items = s.Suggest(context.Background(), "info ")
	have = nil
	for _, it := range items {
		have = append(have, it.Word)
	}
	if !slices.Contains(have, "from") || !slices.Contains(have, "virtual-firewall") || slices.Contains(have, "deployments") {
		t.Errorf("info offers %v", have)
	}
}

func TestShowInterface(t *testing.T) {
	s, out, m := newTest(t)
	run(t, s,
		"configure",
		"hostname host",
		"interface wan0 description uplink",
		"virtual-firewall fw interface lan0 enabled false",
		"commit now",
	)
	s.env.State = func(context.Context) (*datastore.Tree, error) {
		tr := m.running.Clone()
		for _, inst := range append([]*datastore.Node{tr.Root}, tr.Root.Lists["virtual-firewall"]...) {
			st := inst.AddContainer(inst.S.Child("state"))
			ls := st.S.Child("interfaces")
			name := map[string]string{"host": "wan0", "fw": "lan0"}[scopeName(inst)]
			d := st.AddEntry(ls, map[string]string{"name": name, "kind": "ethernet", "state": "up", "mtu": "1500", "rx-bytes": "1234"})
			d.LeafLists["addresses"] = []string{"192.0.2.1/24", "2001:db8::1/64"}
			st.AddEntry(ls, map[string]string{"name": "vrf1", "kind": "vrf", "state": "up"})
		}
		return tr, nil
	}
	out.Reset()
	run(t, s, "show interface")
	for _, want := range []string{"VF", "host", "wan0", "enable", "lan0", "disable", "2001:db8::1/64", "vrf1"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("show interface lacks %q:\n%s", want, out)
		}
	}
	out.Reset()
	run(t, s, "show interface wan0")
	for _, want := range []string{"interface wan0", "uplink", "oper-state", "1234"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("show interface wan0 lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out.String(), "lan0") {
		t.Errorf("show interface wan0 shows lan0:\n%s", out)
	}
	if err := s.Exec(context.Background(), "show interface nosuch"); err == nil {
		t.Error("show interface of a missing one")
	}
	// Inside a virtual firewall, that one's alone.
	s.cwd = datastore.Path{{Name: "virtual-firewall", Keys: []string{"fw"}}}
	out.Reset()
	run(t, s, "show interface")
	if strings.Contains(out.String(), "wan0") || !strings.Contains(out.String(), "lan0") {
		t.Errorf("show interface in fw:\n%s", out)
	}
}

func TestPipeGrep(t *testing.T) {
	s, out, _ := newTest(t)
	run(t, s, "configure",
		"virtual-firewall host interface wan0 description \"the uplink\"",
		"virtual-firewall host interface lan0 mtu 9000",
	)
	out.Reset()
	run(t, s, "info flat | grep wan0")
	if got := out.String(); !strings.Contains(got, "wan0") || strings.Contains(got, "lan0") {
		t.Errorf("grep wan0:\n%s", got)
	}
	out.Reset()
	run(t, s, "info flat | grep -v wan0 | grep -i MTU")
	if got := out.String(); !strings.Contains(got, "lan0") || strings.Contains(got, "wan0") {
		t.Errorf("grep -v | grep -i:\n%s", got)
	}
	for _, line := range []string{"info | cat", "info | grep", "info | grep ("} {
		if err := s.Exec(context.Background(), line); err == nil {
			t.Errorf("%q: no error", line)
		}
	}
	out.Reset()
	run(t, s, `set virtual-firewall host interface wan0 description "a | b"`)
	if out.Len() != 0 {
		t.Errorf("quoted pipe: %q", out.String())
	}
}

func TestPager(t *testing.T) {
	s, out, _ := newTest(t)
	var paged []string
	s.page = func(text string) { paged = append(paged, text) }
	run(t, s, "pwc", "pager off", "pwc")
	if len(paged) != 1 || !strings.Contains(out.String(), "The pager is off.") {
		t.Errorf("paged %q, out %q", paged, out.String())
	}
	run(t, s, "pager on", "pwc | grep zzz", "pwc | grep running")
	if len(paged) != 2 {
		t.Errorf("paged %q", paged)
	}
}

func TestTerminalPage(t *testing.T) {
	var screen bytes.Buffer
	in := bytes.NewBufferString(" q")
	tm := NewTerminal(&Env{}, struct {
		io.Reader
		io.Writer
	}{in, &screen})
	tm.SetSize(80, 5)
	var text strings.Builder
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&text, "line%d\n", i)
	}
	tm.page(text.String())
	got := screen.String()
	if !strings.Contains(got, "line8") || strings.Contains(got, "line9") || strings.Count(got, "--More--") != 2 {
		t.Errorf("screen:\n%q", got)
	}
}

func TestPipeGrepOptions(t *testing.T) {
	text := "a1\nb2\nwan0 x\nc3\nd4\ne5\nwan01\nf6\n"
	cases := []struct{ line, want string }{
		{"grep -A1 wan0", "wan0 x\nc3\n--\nwan01\nf6\n"},
		{"grep -B 1 wan0", "b2\nwan0 x\n--\ne5\nwan01\n"},
		{"grep -C1 wan0", "b2\nwan0 x\nc3\n--\ne5\nwan01\nf6\n"},
		{"grep -C 2 wan0", "a1\nb2\nwan0 x\nc3\nd4\ne5\nwan01\nf6\n"},
		{"grep -w wan0", "wan0 x\n"},
		{"grep -x wan01", "wan01\n"},
		{"grep -F a1", "a1\n"},
		{"grep -F .", ""},
		{"grep -iE WAN0|B2", "b2\nwan0 x\nwan01\n"},
		{`grep -vx "[a-f][0-9]"`, "wan0 x\nwan01\n"},
		{"wc -l", "8\n"},
		{"wc -w", "9\n"},
		{"wc", "      8       9      31\n"},
		{"wc -lc", "      8      31\n"},
	}
	for _, c := range cases {
		st, err := parseStage(lexOrDie(t, c.line))
		if err != nil {
			t.Errorf("%s: %v", c.line, err)
			continue
		}
		if got := st.apply(text); got != c.want {
			t.Errorf("%s:\n%q\nwant\n%q", c.line, got, c.want)
		}
	}
	for _, line := range []string{"grep -A", "grep -A x a", "grep -q a", "wc -z", "wc a"} {
		if _, err := parseStage(lexOrDie(t, line)); err == nil {
			t.Errorf("%q: no error", line)
		}
	}
}

func lexOrDie(t *testing.T, line string) []token {
	toks, _, err := lex(line)
	if err != nil {
		t.Fatal(err)
	}
	return toks
}

// Paths of 1.0.0 are refused since 1.2.0: instance, the names grouped by
// function now, and the routing paths of every VRF's.
func TestOldPathsRefused(t *testing.T) {
	s, _, _ := newTest(t)
	run(t, s, "configure", "hostname host", "routing vrf red route-table 10")
	for _, line := range []string{
		"instance blue rule 7 chain input",
		"rule 7 chain input",
		"ntp-enabled true",
		"/ user admin role admin",
		"bgp main autonomous-system 65000",
		"bgp red autonomous-system 65001",
		"ospf 3 main enabled true",
		"route 7 metric 5",
	} {
		if err := s.Exec(context.Background(), line); err == nil {
			t.Errorf("%q taken", line)
		}
	}
}

func TestHelpSplitsCommands(t *testing.T) {
	s, _, _ := newTest(t)
	run(t, s, "configure")
	isCmd := func(w string) bool {
		return slices.ContainsFunc(commands, func(c struct{ name, help string }) bool { return c.name == w })
	}
	_, items := s.Suggest(context.Background(), "")
	sep := slices.IndexFunc(items, Item.separator)
	if sep < 0 {
		t.Fatalf("no separator in %v", items)
	}
	for _, it := range items[sep+1:] {
		if !isCmd(it.Word) {
			t.Errorf("%q after the separator is no command", it.Word)
		}
	}
	for _, it := range items[:sep] {
		if isCmd(it.Word) {
			t.Errorf("command %q before the separator", it.Word)
		}
	}
}
