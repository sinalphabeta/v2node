package cmd

import "testing"

func TestPprofAddr(t *testing.T) {
	cases := []struct {
		env     string
		port    int
		want    string
		wantErr bool
	}{
		{"", 0, "", false},
		{"", 6060, "127.0.0.1:6060", false},
		{"127.0.0.1:6060", 0, "127.0.0.1:6060", false},
		{"127.0.0.1:6061", 6060, "127.0.0.1:6061", false}, // 环境变量优先
		{"[::1]:6060", 0, "[::1]:6060", false},
		{"localhost:6060", 0, "localhost:6060", false},
		{"127.0.0.2:6060", 0, "127.0.0.2:6060", false},
		{"0.0.0.0:6060", 0, "", true},
		{":6060", 0, "", true},
		{"[::]:6060", 0, "", true},
		{"1.2.3.4:6060", 0, "", true},
		{"example.com:6060", 0, "", true},
		{"6060", 0, "", true},
		{"127.0.0.1", 0, "", true},
		{"127.0.0.1:0", 0, "", true},
		{"127.0.0.1:70000", 0, "", true},
		{"127.0.0.1:abc", 0, "", true},
		{"0.0.0.0:6060", 6060, "", true}, // 环境变量写错时不退回 PprofPort
	}
	for _, c := range cases {
		got, err := pprofAddr(c.env, c.port)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("pprofAddr(%q, %d) = %q, %v; want %q, err=%v", c.env, c.port, got, err, c.want, c.wantErr)
		}
	}
}
