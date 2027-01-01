package patch

import (
	"reflect"
	"testing"
)

// The guest agent is pulled out of a package list so it can be upgraded on
// its own after everything else.
func TestSplitAgent(t *testing.T) {
	rest, agent := splitAgent([]string{"openssl", "qemu-guest-agent", "qemu-guest-agent-tools", "qemu-guest-agent.x86_64", "qemu-guest-agent:amd64", "curl"})
	if !reflect.DeepEqual(rest, []string{"openssl", "qemu-guest-agent-tools", "curl"}) {
		t.Errorf("rest = %v", rest)
	}
	if !reflect.DeepEqual(agent, []string{"qemu-guest-agent", "qemu-guest-agent.x86_64", "qemu-guest-agent:amd64"}) {
		t.Errorf("agent = %v", agent)
	}
	if rest, agent := splitAgent(nil); rest != nil || agent != nil {
		t.Errorf("empty list split into %v, %v", rest, agent)
	}
}
