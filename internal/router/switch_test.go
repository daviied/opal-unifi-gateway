package router

import "testing"

func TestPortLink(t *testing.T) {
	p, ok := parsePortLink("port:1 link:up speed:1000baseT full-duplex txflow rxflow\n")
	if !ok || !p.Up || p.Speed != 1000 || !p.FullDuplex {
		t.Errorf("%+v %v", p, ok)
	}
	if p, ok := parsePortLink("port:2 link:down"); !ok || p.Up {
		t.Errorf("%+v %v", p, ok)
	}
	if _, ok := parsePortLink("Unknown attribute"); ok {
		t.Error("accepted unknown text")
	}
}
