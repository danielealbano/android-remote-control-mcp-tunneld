package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/alecthomas/kong"
	"github.com/danielealbano/android-remote-control-mcp-tunneld/infra/internal/bucket"
)

const (
	dateLayout         = "2006-01-02"
	defaultTextfile    = "/var/lib/node_exporter/textfile_collector/arc_registered_phones.prom"
	defaultStateFile   = "/var/lib/arc-registered-phones/state.json"
	defaultCountryFile = "/srv/tunneld/banfiles/dbip-country-lite.csv"
)

type countCmd struct {
	EnrolledSince string          `name:"enrolled-since" env:"REGISTERED_PHONES_ENROLLED_SINCE" required:"" help:"First UTC day (YYYY-MM-DD) whose enrollments are counted."`
	Textfile      string          `name:"textfile" env:"REGISTERED_PHONES_TEXTFILE" default:"/var/lib/node_exporter/textfile_collector/arc_registered_phones.prom" help:"node_exporter textfile the dashboard box reads."`
	StateFile     string          `name:"state-file" env:"REGISTERED_PHONES_STATE_FILE" default:"/var/lib/arc-registered-phones/state.json" help:"This node's copy of the state (the bucket holds the shared one)."`
	CountryFile   string          `name:"country-file" env:"REGISTERED_PHONES_COUNTRY_FILE" default:"/srv/tunneld/banfiles/dbip-country-lite.csv" help:"DB-IP Country Lite CSV that gives each phone address its country (the file tunneld's country bans use)."`
	S3            bucket.Settings `embed:""`
}

type historyCmd struct {
	StateFile   string        `name:"state-file" default:"/var/lib/arc-registered-phones/state.json" help:"The state to rebuild the history from (this node's copy)."`
	From        string        `name:"from" required:"" help:"First time of the history (RFC 3339)."`
	Until       string        `name:"until" required:"" help:"End of the history (RFC 3339, not included)."`
	TotalsUntil string        `name:"totals-until" help:"End of the arc_registered_phones and count-time samples (RFC 3339, not included); empty writes them for the whole history."`
	Step        time.Duration `name:"step" default:"2m" help:"Time between two samples."`
	Label       []string      `name:"label" help:"A label (name=value) every sample gets, such as those Prometheus adds when it scrapes the node; repeat for each."`
	Out         string        `name:"out" required:"" help:"OpenMetrics file to write, for promtool tsdb create-blocks-from openmetrics."`
}

type cli struct {
	Count   countCmd   `cmd:"" default:"withargs" help:"Count the registered phones and their countries for the dashboard (the default)."`
	History historyCmd `cmd:"" help:"Write the past counts rebuilt from the state as OpenMetrics, to load into Prometheus."`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := execute(ctx, os.Args[1:], slog.New(slog.NewTextHandler(os.Stderr, nil)))
	stop()
	os.Exit(code)
}

const (
	failedMsg        = "the registered-phones count failed, so this node's dashboard file was not updated; the dashboard ignores counts more than two hours old"
	historyFailedMsg = "the registered-phones history was not written"
)

func execute(ctx context.Context, args []string, logger *slog.Logger, opts ...jobOption) int {
	var c cli
	command, err := parseArgs(&c, args)
	if err != nil {
		msg := failedMsg
		if len(args) > 0 && args[0] == "history" {
			msg = historyFailedMsg
		}
		logger.Error(msg, "err", fmt.Errorf("read the settings: %w", err))
		return 1
	}
	if command == "history" {
		if err := runHistory(c.History); err != nil {
			logger.Error(historyFailedMsg, "out", c.History.Out, "err", err)
			return 1
		}
		logger.Info("wrote the registered-phones history", "out", c.History.Out, "from", c.History.From, "until", c.History.Until)
		return 0
	}
	if err := runOnce(ctx, c.Count, logger, opts...); err != nil {
		logger.Error(failedMsg, "textfile", c.Count.Textfile, "err", err)
		return 1
	}
	return 0
}

func parseArgs(c *cli, args []string) (string, error) {
	p, err := kong.New(c,
		kong.Name("arc-registered-phones"),
		kong.Description("Keeps the count of the phones enrolled since a day that got a certificate, and of the countries they connected from, for the dashboard."),
	)
	if err != nil {
		return "", err
	}
	kctx, err := p.Parse(args)
	if err != nil {
		return "", err
	}
	return kctx.Command(), nil
}

func bucketConfig(s bucket.Settings) (bucket.Config, error) {
	cfg, err := s.Config()
	if err != nil {
		return bucket.Config{}, err
	}
	cfg.Timeout = defaultTimeout
	return cfg, nil
}

func runOnce(ctx context.Context, c countCmd, logger *slog.Logger, opts ...jobOption) error {
	bcfg, err := bucketConfig(c.S3)
	if err != nil {
		return err
	}
	since, err := time.Parse(dateLayout, c.EnrolledSince)
	if err != nil {
		return fmt.Errorf("read the first counted day %q, which must be YYYY-MM-DD: %w", c.EnrolledSince, err)
	}
	j, err := newJob(jobConfig{
		Store:         bucket.New(bcfg),
		EnrolledSince: since,
		StateFile:     c.StateFile,
		Textfile:      c.Textfile,
		CountryFile:   c.CountryFile,
		Logger:        logger,
	}, opts...)
	if err != nil {
		return err
	}
	return j.run(ctx)
}

func runHistory(c historyCmd) error {
	var o historyOptions
	for _, t := range []struct {
		flag, raw string
		dst       *time.Time
	}{{"--from", c.From, &o.from}, {"--until", c.Until, &o.until}, {"--totals-until", c.TotalsUntil, &o.totalsUntil}} {
		if t.raw == "" {
			continue
		}
		at, err := time.Parse(time.RFC3339, t.raw)
		if err != nil {
			return fmt.Errorf("read %s %q, which must be an RFC 3339 time: %w", t.flag, t.raw, err)
		}
		*t.dst = at.UTC()
	}
	labels, err := parseLabels(c.Label)
	if err != nil {
		return err
	}
	o.labels, o.step = labels, c.Step
	if err := o.validate(); err != nil {
		return err
	}
	if c.StateFile == "" {
		return errors.New("the state file path is empty")
	}
	body, err := os.ReadFile(c.StateFile)
	if err != nil {
		return fmt.Errorf("read the state %s: %w", c.StateFile, err)
	}
	s, err := decodeState(body, "at "+c.StateFile, "so no history is written")
	if err != nil {
		return err
	}
	return writeHistoryFile(c.Out, s, o)
}
