package remote

import (
	"reflect"
	"testing"
)

func TestLineWriter(t *testing.T) {
	var got []string
	w := &lineWriter{fn: func(l string) { got = append(got, l) }}
	for _, chunk := range []string{"Unpacking fo", "o (1.2) ...\nSetting up", " foo\r\n", "Progress: 10%\rProgress: 90%\rdone\n", "tail"} {
		_, _ = w.Write([]byte(chunk))
	}
	if want := []string{"Unpacking foo (1.2) ...", "Setting up foo", "done"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("before flush: %q, want %q", got, want)
	}
	w.flush()
	_, _ = w.Write([]byte("late\n"))
	if got[len(got)-1] != "tail" || len(got) != 4 {
		t.Fatalf("after flush: %q", got)
	}
}
