package connectapi

import (
	"context"

	"connectrpc.com/connect"
	metricsv1 "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func ListMetricDefinitionsForMCP(ctx context.Context) (*metricsv1.ListMetricDefinitionsResponse, error) {
	resp, err := (&metricsService{}).ListMetricDefinitions(ctx, connect.NewRequest(&metricsv1.ListMetricDefinitionsRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func QueryMetricsForMCP(ctx context.Context, req *metricsv1.QueryMetricsRequest) (*metricsv1.QueryMetricsResponse, error) {
	resp, err := (&metricsService{}).QueryMetrics(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func ListPingTasksForMCP(ctx context.Context) (*metricsv1.ListPingTasksResponse, error) {
	resp, err := (&metricsService{}).ListPingTasks(ctx, connect.NewRequest(&metricsv1.ListPingTasksRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func GetPingStatsForMCP(ctx context.Context, req *metricsv1.GetPingStatsRequest) (*metricsv1.GetPingStatsResponse, error) {
	resp, err := (&metricsService{}).GetPingStats(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func GetTrafficEvidenceOverviewForMCP(ctx context.Context) (*metricsv1.GetTrafficEvidenceOverviewResponse, error) {
	resp, err := (&metricsService{}).GetTrafficEvidenceOverview(ctx, connect.NewRequest(&metricsv1.GetTrafficEvidenceOverviewRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func ListTrafficEvidenceForMCP(ctx context.Context, req *metricsv1.ListTrafficEvidenceRequest) (*metricsv1.ListTrafficEvidenceResponse, error) {
	resp, err := (&metricsService{}).ListTrafficEvidence(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func ListSealedRecordsForMCP(ctx context.Context) ([]byte, error) {
	resp, err := listSealedRecords(ctx, connect.NewRequest(wrapperspb.Bytes(nil)))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetValue(), nil
}

func DownloadSealedRecordForMCP(ctx context.Context, name string) ([]byte, error) {
	resp, err := downloadSealedRecord(ctx, connect.NewRequest(wrapperspb.Bytes([]byte(name))))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetValue(), nil
}
