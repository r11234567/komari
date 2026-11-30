package connectapi

import (
	"github.com/komari-monitor/komari/database/privilegeddelivery"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestQGAFlagAbsentOnWireWhenDisabled(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		var r privilegeddelivery.Revision
		r.Settings.QgaAuditEnabled = enabled
		raw, err := proto.Marshal(privilegedRevisionToProto(r).Privileged)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for len(raw) > 0 {
			n, typ, k := protowire.ConsumeTag(raw)
			if k < 0 {
				t.Fatal(k)
			}
			raw = raw[k:]
			if n == 9 {
				found = true
			}
			k = protowire.ConsumeFieldValue(n, typ, raw)
			if k < 0 {
				t.Fatal(k)
			}
			raw = raw[k:]
		}
		if found != enabled {
			t.Fatalf("tag 9 present=%t enabled=%t", found, enabled)
		}
	}
}
