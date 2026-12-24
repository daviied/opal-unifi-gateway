package router

import (
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LEDs controls the lights of the router. The zero value does not touch them.
type LEDs struct {
	off, blink bool
	until      time.Time
	saved      map[string][2]string // light -> trigger and brightness before a change
}

// LEDState is the part that must stay after a restart of the program.
type LEDState struct {
	Off   bool                 `json:"off"`
	Saved map[string][2]string `json:"saved"`
}

func (l *LEDs) State() LEDState { return LEDState{l.off, l.saved} }

func NewLEDs(s LEDState) LEDs { return LEDs{off: s.Off, saved: s.Saved} }

// locateTime stops the "Locate" light if the controller does not.
const locateTime = 10 * time.Minute

func (l *LEDs) Enable(on bool) {
	if l.off == !on {
		return
	}
	l.off = !on
	log.Printf("lights on: %v", on)
	l.apply()
}

func (l *LEDs) Locate(on bool) {
	if l.blink == on {
		return
	}
	l.blink, l.until = on, time.Now().Add(locateTime)
	log.Printf("locate: %v", on)
	l.apply()
}

func (l *LEDs) Tick() {
	if l.blink && time.Now().After(l.until) {
		l.blink = false
		l.apply()
	} else if l.off && !l.blink {
		// The scripts of the router can turn a light on again.
		l.write("none", "0")
	}
}

func (l *LEDs) apply() {
	switch {
	case l.blink:
		l.write("timer", "1")
	case l.off:
		l.write("none", "0")
	default:
		for d, v := range l.saved {
			os.WriteFile(d+"/trigger", []byte(v[0]), 0o644)
			os.WriteFile(d+"/brightness", []byte(v[1]), 0o644)
		}
		l.saved = nil
	}
}

func (l *LEDs) list() []string {
	d, _ := filepath.Glob("/sys/class/leds/*")
	return d
}

func (l *LEDs) write(trigger, brightness string) {
	if l.saved == nil {
		l.saved = map[string][2]string{}
		for _, d := range l.list() {
			// "none [timer] heartbeat": the active one has the brackets.
			t, _ := os.ReadFile(d + "/trigger")
			_, now, _ := strings.Cut(string(t), "[")
			now, _, _ = strings.Cut(now, "]")
			b, _ := os.ReadFile(d + "/brightness")
			l.saved[d] = [2]string{now, strings.TrimSpace(string(b))}
		}
	}
	for _, d := range l.list() {
		os.WriteFile(d+"/trigger", []byte(trigger), 0o644)
		os.WriteFile(d+"/brightness", []byte(brightness), 0o644)
	}
}
