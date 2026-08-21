package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	p4v1 "github.com/p4lang/p4runtime/go/p4/v1"
	"github.com/zhh2001/p4runtime-go-controller/client"
	"github.com/zhh2001/p4runtime-go-controller/codec"
	"github.com/zhh2001/p4runtime-go-controller/pipeline"
	"github.com/zhh2001/p4runtime-go-controller/tableentry"
	"google.golang.org/protobuf/proto"
)

const (
	zoneInside  = 1
	zoneOutside = 2

	ingressZoneTable = "MyIngress.ingress_zone"
	routeTable       = "MyIngress.ipv4_lpm"
	aclTable         = "MyIngress.static_acl"

	setZoneAction = "MyIngress.set_zone"
	routeAction   = "MyIngress.route_ipv4"
	aclAllow      = "MyIngress.acl_allow"
	aclDrop       = "MyIngress.acl_drop"
)

type config struct {
	address      string
	deviceID     uint64
	p4info       string
	deviceConfig string
	verifyOnly   bool
	timeout      time.Duration
}

type route struct {
	prefix     string
	dstMAC     string
	srcMAC     string
	port       uint64
	dstZone    uint64
	prefixSize int32
}

var routes = []route{
	{
		prefix:     "10.0.1.0",
		dstMAC:     "02:00:00:00:01:01",
		srcMAC:     "02:aa:00:00:01:fe",
		port:       1,
		dstZone:    zoneInside,
		prefixSize: 24,
	},
	{
		prefix:     "10.0.2.0",
		dstMAC:     "02:00:00:00:02:01",
		srcMAC:     "02:aa:00:00:02:fe",
		port:       2,
		dstZone:    zoneInside,
		prefixSize: 24,
	},
	{
		prefix:     "10.0.3.0",
		dstMAC:     "02:00:00:00:03:01",
		srcMAC:     "02:aa:00:00:03:fe",
		port:       3,
		dstZone:    zoneOutside,
		prefixSize: 24,
	},
}

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(parent context.Context, args []string, output io.Writer) error {
	cfg, err := parseFlags(args)
	if err != nil {
		return err
	}

	p4infoText, err := os.ReadFile(cfg.p4info)
	if err != nil {
		return fmt.Errorf("read P4Info: %w", err)
	}
	deviceConfig, err := os.ReadFile(cfg.deviceConfig)
	if err != nil {
		return fmt.Errorf("read BMv2 JSON: %w", err)
	}
	wantPipeline, err := pipeline.LoadText(p4infoText, deviceConfig)
	if err != nil {
		return err
	}
	wantEntries, err := buildEntries(wantPipeline)
	if err != nil {
		return fmt.Errorf("build table entries: %w", err)
	}

	ctx, cancel := context.WithTimeout(parent, cfg.timeout)
	defer cancel()

	controller, err := client.Dial(ctx, cfg.address,
		client.WithDeviceID(cfg.deviceID),
		client.WithElectionID(client.ElectionID{Low: 1}),
		client.WithInsecure(),
	)
	if err != nil {
		return fmt.Errorf("connect to P4Runtime: %w", err)
	}
	defer controller.Close()

	if err := controller.BecomePrimary(ctx); err != nil {
		return fmt.Errorf("become primary: %w", err)
	}

	if !cfg.verifyOnly {
		if _, err := controller.SetPipeline(ctx, wantPipeline, client.SetPipelineOptions{}); err != nil {
			return fmt.Errorf("install pipeline: %w", err)
		}
		updates := make([]*p4v1.Update, 0, len(wantEntries))
		for _, entry := range wantEntries {
			updates = append(updates, client.TableEntryUpdate(client.UpdateInsert, entry))
		}
		if err := controller.Write(ctx, client.WriteOptions{}, updates...); err != nil {
			return fmt.Errorf("install table entries: %w", err)
		}
	}

	if err := verifyPipeline(ctx, controller, wantPipeline); err != nil {
		return err
	}
	if err := verifyEntries(ctx, controller, wantEntries); err != nil {
		return err
	}

	if cfg.verifyOnly {
		fmt.Fprintf(output, "verified pipeline and %d table entries\n", len(wantEntries))
	} else {
		fmt.Fprintf(output, "installed pipeline and verified %d table entries\n", len(wantEntries))
	}
	return nil
}

func parseFlags(args []string) (config, error) {
	cfg := config{}
	flags := flag.NewFlagSet("firewall-controller", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&cfg.address, "address", "127.0.0.1:9559", "P4Runtime server address")
	flags.Uint64Var(&cfg.deviceID, "device-id", 1, "P4Runtime device ID")
	flags.StringVar(&cfg.p4info, "p4info", "build/firewall.p4info.txtpb", "text P4Info path")
	flags.StringVar(&cfg.deviceConfig, "device-config", "build/firewall.json", "BMv2 JSON path")
	flags.BoolVar(&cfg.verifyOnly, "verify-only", false, "verify the installed configuration without changing it")
	flags.DurationVar(&cfg.timeout, "timeout", 15*time.Second, "overall P4Runtime operation timeout")
	if err := flags.Parse(args); err != nil {
		return config{}, err
	}
	if flags.NArg() != 0 {
		return config{}, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if cfg.address == "" {
		return config{}, errors.New("P4Runtime address must not be empty")
	}
	if cfg.deviceID == 0 {
		return config{}, errors.New("device ID must not be zero")
	}
	if cfg.timeout <= 0 {
		return config{}, errors.New("timeout must be positive")
	}
	return cfg, nil
}

func buildEntries(p *pipeline.Pipeline) ([]*p4v1.TableEntry, error) {
	var entries []*p4v1.TableEntry

	for _, item := range []struct {
		port uint64
		zone uint64
	}{{1, zoneInside}, {2, zoneInside}, {3, zoneOutside}} {
		entry, err := tableentry.NewBuilder(p, ingressZoneTable).
			Match("standard_metadata.ingress_port", tableentry.Exact(codec.MustEncodeUint(item.port, 9))).
			Action(setZoneAction, tableentry.Param("zone", codec.MustEncodeUint(item.zone, 2))).
			Build()
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}

	for _, item := range routes {
		entry, err := tableentry.NewBuilder(p, routeTable).
			Match("hdr.ipv4.dst_addr", tableentry.LPM(codec.MustIPv4(item.prefix), item.prefixSize)).
			Action(routeAction,
				tableentry.Param("dst_mac", codec.MustMAC(item.dstMAC)),
				tableentry.Param("src_mac", codec.MustMAC(item.srcMAC)),
				tableentry.Param("port", codec.MustEncodeUint(item.port, 9)),
				tableentry.Param("dst_zone", codec.MustEncodeUint(item.dstZone, 2)),
			).
			Build()
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}

	deny, err := tableentry.NewBuilder(p, aclTable).
		Match("meta.ingress_zone", exactTernary(zoneInside, 2)).
		Match("meta.egress_zone", exactTernary(zoneOutside, 2)).
		Match("hdr.ipv4.src_addr", prefixTernary("10.0.1.0", 24)).
		Match("hdr.ipv4.dst_addr", prefixTernary("10.0.3.0", 24)).
		Match("hdr.ipv4.protocol", exactTernary(6, 8)).
		Match("meta.l4_dst_port", exactTernary(8081, 16)).
		Action(aclDrop).
		Priority(300).
		Build()
	if err != nil {
		return nil, err
	}
	entries = append(entries, deny)

	allowUDP, err := tableentry.NewBuilder(p, aclTable).
		Match("meta.ingress_zone", exactTernary(zoneInside, 2)).
		Match("meta.egress_zone", exactTernary(zoneOutside, 2)).
		Match("hdr.ipv4.protocol", exactTernary(17, 8)).
		Match("meta.l4_dst_port", exactTernary(9000, 16)).
		Action(aclAllow).
		Priority(200).
		Build()
	if err != nil {
		return nil, err
	}
	entries = append(entries, allowUDP)

	allowTCP, err := tableentry.NewBuilder(p, aclTable).
		Match("meta.ingress_zone", exactTernary(zoneInside, 2)).
		Match("meta.egress_zone", exactTernary(zoneOutside, 2)).
		Match("hdr.ipv4.protocol", exactTernary(6, 8)).
		Action(aclAllow).
		Priority(100).
		Build()
	if err != nil {
		return nil, err
	}
	entries = append(entries, allowTCP)

	return entries, nil
}

func exactTernary(value uint64, bitwidth int) tableentry.MatchValue {
	mask := uint64(1)<<bitwidth - 1
	return tableentry.Ternary(
		codec.MustEncodeUint(value, bitwidth),
		codec.MustEncodeUint(mask, bitwidth),
	)
}

func prefixTernary(address string, prefixSize int) tableentry.MatchValue {
	mask, err := codec.TernaryMask(prefixSize, 32)
	if err != nil {
		panic(err)
	}
	return tableentry.Ternary(codec.MustIPv4(address), mask)
}

type runtimeClient interface {
	GetPipeline(context.Context) (*pipeline.Pipeline, error)
	ReadTableEntries(context.Context, uint32) ([]*p4v1.TableEntry, error)
}

func verifyPipeline(ctx context.Context, controller runtimeClient, want *pipeline.Pipeline) error {
	got, err := controller.GetPipeline(ctx)
	if err != nil {
		return fmt.Errorf("read back pipeline: %w", err)
	}
	if !proto.Equal(got.Info(), want.Info()) {
		return errors.New("pipeline P4Info readback differs from requested P4Info")
	}
	if !bytes.Equal(got.DeviceConfig(), want.DeviceConfig()) {
		return errors.New("pipeline device configuration readback differs from requested BMv2 JSON")
	}
	return nil
}

func verifyEntries(ctx context.Context, controller runtimeClient, want []*p4v1.TableEntry) error {
	byTable := make(map[uint32][]*p4v1.TableEntry)
	for _, entry := range want {
		byTable[entry.GetTableId()] = append(byTable[entry.GetTableId()], entry)
	}
	tableIDs := make([]uint32, 0, len(byTable))
	for tableID := range byTable {
		tableIDs = append(tableIDs, tableID)
	}
	sort.Slice(tableIDs, func(i, j int) bool { return tableIDs[i] < tableIDs[j] })

	for _, tableID := range tableIDs {
		got, err := controller.ReadTableEntries(ctx, tableID)
		if err != nil {
			return fmt.Errorf("read back table %#x: %w", tableID, err)
		}
		if err := compareTableEntries(byTable[tableID], got); err != nil {
			return fmt.Errorf("verify table %#x: %w", tableID, err)
		}
	}
	return nil
}

func compareTableEntries(want, got []*p4v1.TableEntry) error {
	wantKeys, err := entryKeys(want)
	if err != nil {
		return fmt.Errorf("encode expected entries: %w", err)
	}
	gotKeys, err := entryKeys(got)
	if err != nil {
		return fmt.Errorf("encode readback entries: %w", err)
	}
	if len(wantKeys) != len(gotKeys) {
		return fmt.Errorf("entry count differs: want %d, got %d", len(wantKeys), len(gotKeys))
	}
	for i := range wantKeys {
		if !bytes.Equal(wantKeys[i], gotKeys[i]) {
			return fmt.Errorf("entry %d differs", i)
		}
	}
	return nil
}

func entryKeys(entries []*p4v1.TableEntry) ([][]byte, error) {
	keys := make([][]byte, 0, len(entries))
	for _, entry := range entries {
		if entry == nil {
			return nil, errors.New("nil table entry")
		}
		normalized := proto.Clone(entry).(*p4v1.TableEntry)
		sort.Slice(normalized.Match, func(i, j int) bool {
			return normalized.Match[i].GetFieldId() < normalized.Match[j].GetFieldId()
		})
		if action := normalized.GetAction().GetAction(); action != nil {
			sort.Slice(action.Params, func(i, j int) bool {
				return action.Params[i].GetParamId() < action.Params[j].GetParamId()
			})
		}
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(normalized)
		if err != nil {
			return nil, err
		}
		keys = append(keys, encoded)
	}
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i], keys[j]) < 0 })
	return keys, nil
}
