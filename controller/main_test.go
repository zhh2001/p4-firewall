package main

import (
	"context"
	"net"
	"reflect"
	"sort"
	"strconv"
	"testing"
	"time"

	p4configv1 "github.com/p4lang/p4runtime/go/p4/config/v1"
	p4v1 "github.com/p4lang/p4runtime/go/p4/v1"
	"github.com/zhh2001/p4runtime-go-controller/pipeline"
	"google.golang.org/protobuf/proto"
)

func testPipeline(t *testing.T) *pipeline.Pipeline {
	t.Helper()

	match := func(id uint32, name string, bitwidth int32, kind p4configv1.MatchField_MatchType) *p4configv1.MatchField {
		return &p4configv1.MatchField{
			Id:       id,
			Name:     name,
			Bitwidth: bitwidth,
			Match:    &p4configv1.MatchField_MatchType_{MatchType: kind},
		}
	}
	action := func(id uint32, name string, params ...*p4configv1.Action_Param) *p4configv1.Action {
		return &p4configv1.Action{
			Preamble: &p4configv1.Preamble{Id: id, Name: name},
			Params:   params,
		}
	}

	const (
		zoneTableID  = 0x02000001
		routeTableID = 0x02000002
		aclTableID   = 0x02000003
		setZoneID    = 0x01000001
		routeID      = 0x01000002
		aclAllowID   = 0x01000003
		aclDropID    = 0x01000004
	)

	info := &p4configv1.P4Info{
		Actions: []*p4configv1.Action{
			action(setZoneID, setZoneAction,
				&p4configv1.Action_Param{Id: 1, Name: "zone", Bitwidth: 2}),
			action(routeID, routeAction,
				&p4configv1.Action_Param{Id: 1, Name: "dst_mac", Bitwidth: 48},
				&p4configv1.Action_Param{Id: 2, Name: "src_mac", Bitwidth: 48},
				&p4configv1.Action_Param{Id: 3, Name: "port", Bitwidth: 9},
				&p4configv1.Action_Param{Id: 4, Name: "dst_zone", Bitwidth: 2}),
			action(aclAllowID, aclAllow),
			action(aclDropID, aclDrop),
		},
		Tables: []*p4configv1.Table{
			{
				Preamble:    &p4configv1.Preamble{Id: zoneTableID, Name: ingressZoneTable},
				Size:        8,
				MatchFields: []*p4configv1.MatchField{match(1, "standard_metadata.ingress_port", 9, p4configv1.MatchField_EXACT)},
				ActionRefs:  []*p4configv1.ActionRef{{Id: setZoneID}},
			},
			{
				Preamble:    &p4configv1.Preamble{Id: routeTableID, Name: routeTable},
				Size:        32,
				MatchFields: []*p4configv1.MatchField{match(1, "hdr.ipv4.dst_addr", 32, p4configv1.MatchField_LPM)},
				ActionRefs:  []*p4configv1.ActionRef{{Id: routeID}},
			},
			{
				Preamble: &p4configv1.Preamble{Id: aclTableID, Name: aclTable},
				Size:     128,
				MatchFields: []*p4configv1.MatchField{
					match(1, "meta.ingress_zone", 2, p4configv1.MatchField_TERNARY),
					match(2, "meta.egress_zone", 2, p4configv1.MatchField_TERNARY),
					match(3, "hdr.ipv4.src_addr", 32, p4configv1.MatchField_TERNARY),
					match(4, "hdr.ipv4.dst_addr", 32, p4configv1.MatchField_TERNARY),
					match(5, "hdr.ipv4.protocol", 8, p4configv1.MatchField_TERNARY),
					match(6, "meta.l4_src_port", 16, p4configv1.MatchField_TERNARY),
					match(7, "meta.l4_dst_port", 16, p4configv1.MatchField_TERNARY),
				},
				ActionRefs: []*p4configv1.ActionRef{{Id: aclAllowID}, {Id: aclDropID}},
			},
		},
	}
	p, err := pipeline.New(info, []byte("device-config"))
	if err != nil {
		t.Fatalf("create test pipeline: %v", err)
	}
	return p
}

func TestParseFlags(t *testing.T) {
	cfg, err := parseFlags(nil)
	if err != nil {
		t.Fatalf("parse defaults: %v", err)
	}
	if cfg.address != "127.0.0.1:9559" || cfg.deviceID != 1 || cfg.timeout != 15*time.Second {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	cfg, err = parseFlags([]string{
		"-address", "192.0.2.1:9559",
		"-device-id", "7",
		"-verify-only",
		"-timeout", "3s",
	})
	if err != nil {
		t.Fatalf("parse explicit flags: %v", err)
	}
	if cfg.address != "192.0.2.1:9559" || cfg.deviceID != 7 || !cfg.verifyOnly || cfg.timeout != 3*time.Second {
		t.Fatalf("unexpected explicit configuration: %+v", cfg)
	}

	for _, args := range [][]string{
		{"-address", ""},
		{"-device-id", "0"},
		{"-timeout", "0s"},
		{"unexpected"},
	} {
		if _, err := parseFlags(args); err == nil {
			t.Errorf("parseFlags(%q) succeeded unexpectedly", args)
		}
	}
}

func TestBuildEntries(t *testing.T) {
	p := testPipeline(t)
	entries, err := buildEntries(p)
	if err != nil {
		t.Fatalf("build entries: %v", err)
	}
	if len(entries) != 9 {
		t.Fatalf("entry count: got %d, want 9", len(entries))
	}

	counts := map[string]int{}
	aclEntries := map[int32]*p4v1.TableEntry{}
	for _, entry := range entries {
		table, ok := p.TableByID(entry.GetTableId())
		if !ok {
			t.Fatalf("unknown table ID %#x", entry.GetTableId())
		}
		counts[table.Name]++
		if table.Name == aclTable {
			aclEntries[entry.GetPriority()] = entry
		}
	}
	wantCounts := map[string]int{ingressZoneTable: 3, routeTable: 3, aclTable: 3}
	if !reflect.DeepEqual(counts, wantCounts) {
		t.Fatalf("table entry counts: got %v, want %v", counts, wantCounts)
	}

	wantACL := map[int32]struct {
		action string
		fields []string
		values map[string]ternaryValue
	}{
		300: {
			aclDrop,
			[]string{"hdr.ipv4.dst_addr", "hdr.ipv4.protocol", "hdr.ipv4.src_addr", "meta.egress_zone", "meta.ingress_zone", "meta.l4_dst_port"},
			map[string]ternaryValue{
				"meta.ingress_zone": {zoneInside, 0x3},
				"meta.egress_zone":  {zoneOutside, 0x3},
				"hdr.ipv4.src_addr": {0x0a000100, 0xffffff00},
				"hdr.ipv4.dst_addr": {0x0a000300, 0xffffff00},
				"hdr.ipv4.protocol": {6, 0xff},
				"meta.l4_dst_port":  {8081, 0xffff},
			},
		},
		200: {
			aclAllow,
			[]string{"hdr.ipv4.protocol", "meta.egress_zone", "meta.ingress_zone", "meta.l4_dst_port"},
			map[string]ternaryValue{
				"meta.ingress_zone": {zoneInside, 0x3},
				"meta.egress_zone":  {zoneOutside, 0x3},
				"hdr.ipv4.protocol": {17, 0xff},
				"meta.l4_dst_port":  {9000, 0xffff},
			},
		},
		100: {
			aclAllow,
			[]string{"hdr.ipv4.protocol", "meta.egress_zone", "meta.ingress_zone"},
			map[string]ternaryValue{
				"meta.ingress_zone": {zoneInside, 0x3},
				"meta.egress_zone":  {zoneOutside, 0x3},
				"hdr.ipv4.protocol": {6, 0xff},
			},
		},
	}
	for priority, want := range wantACL {
		entry := aclEntries[priority]
		if entry == nil {
			t.Fatalf("missing ACL entry with priority %d", priority)
		}
		action, ok := p.ActionByID(entry.GetAction().GetAction().GetActionId())
		if !ok || action.Name != want.action {
			t.Errorf("ACL priority %d action: got %v, want %s", priority, action, want.action)
		}
		gotFields := matchFieldNames(t, p, entry)
		if !reflect.DeepEqual(gotFields, want.fields) {
			t.Errorf("ACL priority %d fields: got %v, want %v", priority, gotFields, want.fields)
		}
		gotValues := ternaryValues(t, p, entry)
		if !reflect.DeepEqual(gotValues, want.values) {
			t.Errorf("ACL priority %d values: got %v, want %v", priority, gotValues, want.values)
		}
	}

	assertZoneEntries(t, p, entries)
	assertRouteEntries(t, p, entries)
}

type ternaryValue struct {
	value uint64
	mask  uint64
}

func ternaryValues(t *testing.T, p *pipeline.Pipeline, entry *p4v1.TableEntry) map[string]ternaryValue {
	t.Helper()
	table, ok := p.TableByID(entry.GetTableId())
	if !ok {
		t.Fatalf("unknown table ID %#x", entry.GetTableId())
	}
	values := make(map[string]ternaryValue, len(entry.GetMatch()))
	for _, field := range entry.GetMatch() {
		definition, ok := table.MatchFieldByID(field.GetFieldId())
		if !ok {
			t.Fatalf("unknown match field ID %d", field.GetFieldId())
		}
		value := field.GetTernary()
		if value == nil {
			t.Fatalf("field %s is not ternary", definition.Name)
		}
		values[definition.Name] = ternaryValue{
			value: decodeUint(value.GetValue()),
			mask:  decodeUint(value.GetMask()),
		}
	}
	return values
}

func assertZoneEntries(t *testing.T, p *pipeline.Pipeline, entries []*p4v1.TableEntry) {
	t.Helper()
	want := map[uint64]uint64{1: zoneInside, 2: zoneInside, 3: zoneOutside}
	got := map[uint64]uint64{}
	table, _ := p.Table(ingressZoneTable)
	for _, entry := range entries {
		if entry.GetTableId() != table.ID {
			continue
		}
		port := decodeUint(entry.GetMatch()[0].GetExact().GetValue())
		zone := decodeUint(entry.GetAction().GetAction().GetParams()[0].GetValue())
		got[port] = zone
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("zone entries: got %v, want %v", got, want)
	}
}

func assertRouteEntries(t *testing.T, p *pipeline.Pipeline, entries []*p4v1.TableEntry) {
	t.Helper()
	type routeValues struct {
		dstMAC  string
		srcMAC  string
		port    uint64
		dstZone uint64
	}
	want := map[string]routeValues{
		"10.0.1.0/24": {"02:00:00:00:01:01", "02:aa:00:00:01:fe", 1, zoneInside},
		"10.0.2.0/24": {"02:00:00:00:02:01", "02:aa:00:00:02:fe", 2, zoneInside},
		"10.0.3.0/24": {"02:00:00:00:03:01", "02:aa:00:00:03:fe", 3, zoneOutside},
	}
	got := map[string]routeValues{}
	table, _ := p.Table(routeTable)
	for _, entry := range entries {
		if entry.GetTableId() != table.ID {
			continue
		}
		lpm := entry.GetMatch()[0].GetLpm()
		key := net.IP(lpm.GetValue()).String() + "/" + strconv.Itoa(int(lpm.GetPrefixLen()))
		values := routeValues{}
		action, _ := p.ActionByID(entry.GetAction().GetAction().GetActionId())
		for _, param := range entry.GetAction().GetAction().GetParams() {
			definition, _ := action.ParamByID(param.GetParamId())
			switch definition.Name {
			case "dst_mac":
				values.dstMAC = net.HardwareAddr(param.GetValue()).String()
			case "src_mac":
				values.srcMAC = net.HardwareAddr(param.GetValue()).String()
			case "port":
				values.port = decodeUint(param.GetValue())
			case "dst_zone":
				values.dstZone = decodeUint(param.GetValue())
			}
		}
		got[key] = values
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("route entries: got %v, want %v", got, want)
	}
}

func TestCompareTableEntriesIgnoresEncodingOrder(t *testing.T) {
	p := testPipeline(t)
	want, err := buildEntries(p)
	if err != nil {
		t.Fatalf("build entries: %v", err)
	}
	got := make([]*p4v1.TableEntry, len(want))
	for i, entry := range want {
		clone := proto.Clone(entry).(*p4v1.TableEntry)
		reverseMatches(clone.Match)
		if action := clone.GetAction().GetAction(); action != nil {
			reverseParams(action.Params)
		}
		got[len(want)-1-i] = clone
	}
	if err := compareTableEntries(want, got); err != nil {
		t.Fatalf("equivalent entries did not compare equal: %v", err)
	}

	got[0].Priority++
	if err := compareTableEntries(want, got); err == nil {
		t.Fatal("different entries compared equal")
	}
	if err := compareTableEntries(want, got[:len(got)-1]); err == nil {
		t.Fatal("different entry counts compared equal")
	}
}

type fakeRuntimeClient struct {
	pipeline *pipeline.Pipeline
	entries  map[uint32][]*p4v1.TableEntry
}

func (f *fakeRuntimeClient) GetPipeline(context.Context) (*pipeline.Pipeline, error) {
	return f.pipeline, nil
}

func (f *fakeRuntimeClient) ReadTableEntries(_ context.Context, tableID uint32) ([]*p4v1.TableEntry, error) {
	return f.entries[tableID], nil
}

func TestVerifyReadback(t *testing.T) {
	wantPipeline := testPipeline(t)
	wantEntries, err := buildEntries(wantPipeline)
	if err != nil {
		t.Fatalf("build entries: %v", err)
	}
	info := proto.Clone(wantPipeline.Info()).(*p4configv1.P4Info)
	gotPipeline, err := pipeline.New(info, wantPipeline.DeviceConfig())
	if err != nil {
		t.Fatalf("clone pipeline: %v", err)
	}
	fake := &fakeRuntimeClient{pipeline: gotPipeline, entries: map[uint32][]*p4v1.TableEntry{}}
	for _, entry := range wantEntries {
		fake.entries[entry.GetTableId()] = append(fake.entries[entry.GetTableId()], proto.Clone(entry).(*p4v1.TableEntry))
	}

	if err := verifyPipeline(context.Background(), fake, wantPipeline); err != nil {
		t.Fatalf("verify equivalent pipeline: %v", err)
	}
	if err := verifyEntries(context.Background(), fake, wantEntries); err != nil {
		t.Fatalf("verify equivalent entries: %v", err)
	}

	wrongPipeline, err := pipeline.New(info, []byte("different-config"))
	if err != nil {
		t.Fatalf("create mismatched pipeline: %v", err)
	}
	fake.pipeline = wrongPipeline
	if err := verifyPipeline(context.Background(), fake, wantPipeline); err == nil {
		t.Fatal("mismatched device configuration passed verification")
	}
}

func matchFieldNames(t *testing.T, p *pipeline.Pipeline, entry *p4v1.TableEntry) []string {
	t.Helper()
	table, ok := p.TableByID(entry.GetTableId())
	if !ok {
		t.Fatalf("unknown table ID %#x", entry.GetTableId())
	}
	names := make([]string, 0, len(entry.GetMatch()))
	for _, field := range entry.GetMatch() {
		definition, ok := table.MatchFieldByID(field.GetFieldId())
		if !ok {
			t.Fatalf("unknown match field ID %d", field.GetFieldId())
		}
		names = append(names, definition.Name)
	}
	sort.Strings(names)
	return names
}

func decodeUint(value []byte) uint64 {
	var decoded uint64
	for _, octet := range value {
		decoded = decoded<<8 | uint64(octet)
	}
	return decoded
}

func reverseMatches(values []*p4v1.FieldMatch) {
	for left, right := 0, len(values)-1; left < right; left, right = left+1, right-1 {
		values[left], values[right] = values[right], values[left]
	}
}

func reverseParams(values []*p4v1.Action_Param) {
	for left, right := 0, len(values)-1; left < right; left, right = left+1, right-1 {
		values[left], values[right] = values[right], values[left]
	}
}
