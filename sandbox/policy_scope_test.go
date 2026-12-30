package sandbox

import "testing"

func TestDomainAllowedSuffixBoundary(t *testing.T) {
	p, err := NewEgressPolicy("test-task", []string{"gov.cn"}, nil, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}

	tests := []struct {
		host string
		want bool
	}{
		{"gov.cn", true},
		{"example.gov.cn", true},
		{"api.example.gov.cn", true},
		{"evilgov.cn", false},
		{"gov.cn.example", false},
		{"example.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			if got := p.domainAllowed(tt.host); got != tt.want {
				t.Errorf("domainAllowed(%q) = %v, want %v",
					tt.host, got, tt.want)
			}
		})
	}
}
