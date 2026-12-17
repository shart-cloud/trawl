/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package dataset

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"trawl.cloud/trawl/internal/observation"
)

const (
	TrainingUnknown   = "unknown"
	TrainingBenign    = "benign"
	TrainingMalicious = "malicious"
	MatchNone         = "none"
	MatchCommunityID  = "community_id"
	MatchFiveTuple    = "five_tuple_time"
)

// FlowLabel is one Stratosphere bidirectional flow label.
type FlowLabel struct {
	Start           time.Time
	End             time.Time
	Protocol        string
	SourceIP        string
	SourcePort      int32
	DestinationIP   string
	DestinationPort int32
	CommunityID     string
	SourceLabel     string
}

// LabelRow is the separate training-label relation for one Zeek conn record.
type LabelRow struct {
	CaptureID       string `parquet:"capture_id"`
	ObservationID   string `parquet:"observation_id"`
	ZeekUID         string `parquet:"zeek_uid"`
	CommunityID     string `parquet:"community_id"`
	EventTime       string `parquet:"event_time"`
	Protocol        string `parquet:"protocol"`
	SourceIP        string `parquet:"source_ip"`
	SourcePort      int32  `parquet:"source_port"`
	DestinationIP   string `parquet:"destination_ip"`
	DestinationPort int32  `parquet:"destination_port"`
	SourceLabel     string `parquet:"source_label"`
	TrainingLabel   string `parquet:"training_label"`
	MatchMethod     string `parquet:"match_method"`
}

// MatchReport preserves match quality and every unknown-producing case.
type MatchReport struct {
	TotalConnections     int64   `json:"totalConnections"`
	MatchedConnections   int64   `json:"matchedConnections"`
	UnmatchedConnections int64   `json:"unmatchedConnections"`
	CommunityIDMatches   int64   `json:"communityIDMatches"`
	FiveTupleMatches     int64   `json:"fiveTupleMatches"`
	BackgroundAsUnknown  int64   `json:"backgroundAsUnknown"`
	AmbiguousAsUnknown   int64   `json:"ambiguousAsUnknown"`
	MatchRate            float64 `json:"matchRate"`
}

// JoinLabels uses an exact Community ID when one exists, then a
// direction-independent 5-tuple whose time intervals overlap. A tie is unknown
// because choosing one would manufacture a label.
func JoinLabels(captureID string, observations []observation.ObservationV1Alpha2, labels []FlowLabel, tolerance time.Duration) ([]LabelRow, MatchReport) {
	byCommunity := make(map[string][]int)
	for i := range labels {
		if labels[i].CommunityID != "" {
			byCommunity[labels[i].CommunityID] = append(byCommunity[labels[i].CommunityID], i)
		}
	}
	rows := make([]LabelRow, 0)
	report := MatchReport{}
	for i := range observations {
		obs := &observations[i]
		if obs.Source.Kind != observation.SourceZeek || obs.ObservationType != observation.TypeConnection || obs.Flow == nil {
			continue
		}
		report.TotalConnections++
		row := rowFromObservation(captureID, obs)
		matched, method, ambiguous := -1, MatchNone, false
		if candidates := byCommunity[obs.Flow.CommunityID]; obs.Flow.CommunityID != "" && len(candidates) == 1 {
			matched, method = candidates[0], MatchCommunityID
		} else if len(candidates) > 1 {
			matched, ambiguous = closest(obs, labels, candidates, tolerance, false)
			if matched >= 0 && !ambiguous {
				method = MatchCommunityID
			}
		}
		if matched < 0 && !ambiguous {
			candidates := make([]int, 0, 1)
			for index := range labels {
				if tupleMatches(obs.Flow, &labels[index]) && overlaps(obs, &labels[index], tolerance) {
					candidates = append(candidates, index)
				}
			}
			matched, ambiguous = closest(obs, labels, candidates, tolerance, true)
			if matched >= 0 && !ambiguous {
				method = MatchFiveTuple
			}
		}
		if matched >= 0 && !ambiguous {
			row.SourceLabel = labels[matched].SourceLabel
			row.TrainingLabel = classify(labels[matched].SourceLabel)
			row.MatchMethod = method
			report.MatchedConnections++
			if method == MatchCommunityID {
				report.CommunityIDMatches++
			} else {
				report.FiveTupleMatches++
			}
			if row.TrainingLabel == TrainingUnknown && strings.Contains(strings.ToLower(row.SourceLabel), "background") {
				report.BackgroundAsUnknown++
			}
		} else {
			report.UnmatchedConnections++
			if ambiguous {
				report.AmbiguousAsUnknown++
			}
		}
		rows = append(rows, row)
	}
	if report.TotalConnections > 0 {
		report.MatchRate = float64(report.MatchedConnections) / float64(report.TotalConnections)
	}
	return rows, report
}

func rowFromObservation(captureID string, obs *observation.ObservationV1Alpha2) LabelRow {
	row := LabelRow{CaptureID: captureID, ObservationID: obs.ID, ZeekUID: obs.Flow.ZeekUID,
		CommunityID: obs.Flow.CommunityID, EventTime: obs.EventTime.UTC().Format(time.RFC3339Nano),
		Protocol: strings.ToLower(obs.Flow.Protocol), SourceIP: obs.Flow.Source.IP,
		DestinationIP: obs.Flow.Destination.IP, TrainingLabel: TrainingUnknown, MatchMethod: MatchNone}
	if obs.Flow.Source.Port != nil {
		row.SourcePort = *obs.Flow.Source.Port
	}
	if obs.Flow.Destination.Port != nil {
		row.DestinationPort = *obs.Flow.Destination.Port
	}
	return row
}

func closest(obs *observation.ObservationV1Alpha2, labels []FlowLabel, candidates []int, tolerance time.Duration, requireTuple bool) (int, bool) {
	best, bestDistance, tie := -1, time.Duration(1<<63-1), false
	for _, index := range candidates {
		candidate := &labels[index]
		if requireTuple && (!tupleMatches(obs.Flow, candidate) || !overlaps(obs, candidate, tolerance)) {
			continue
		}
		distance := obs.EventTime.Sub(candidate.Start)
		if distance < 0 {
			distance = -distance
		}
		if distance < bestDistance {
			best, bestDistance, tie = index, distance, false
		} else if distance == bestDistance {
			tie = true
		}
	}
	return best, tie
}

func tupleMatches(flow *observation.Flow, label *FlowLabel) bool {
	if !strings.EqualFold(flow.Protocol, label.Protocol) {
		return false
	}
	sourcePort, destinationPort := int32(0), int32(0)
	if flow.Source.Port != nil {
		sourcePort = *flow.Source.Port
	}
	if flow.Destination.Port != nil {
		destinationPort = *flow.Destination.Port
	}
	forward := sameIP(flow.Source.IP, label.SourceIP) && sourcePort == label.SourcePort && sameIP(flow.Destination.IP, label.DestinationIP) && destinationPort == label.DestinationPort
	reverse := sameIP(flow.Source.IP, label.DestinationIP) && sourcePort == label.DestinationPort && sameIP(flow.Destination.IP, label.SourceIP) && destinationPort == label.SourcePort
	return forward || reverse
}

func sameIP(left, right string) bool {
	l, r := net.ParseIP(left), net.ParseIP(right)
	return l != nil && r != nil && l.Equal(r)
}

func overlaps(obs *observation.ObservationV1Alpha2, label *FlowLabel, tolerance time.Duration) bool {
	end := obs.EventTime
	if obs.Details.Connection != nil && obs.Details.Connection.DurationSeconds != nil {
		end = end.Add(time.Duration(*obs.Details.Connection.DurationSeconds * float64(time.Second)))
	}
	return !end.Add(tolerance).Before(label.Start) && !label.End.Add(tolerance).Before(obs.EventTime)
}

func classify(source string) string {
	normalized := strings.ToLower(source)
	switch {
	case strings.Contains(normalized, "background"), strings.Contains(normalized, "to-botnet"), strings.Contains(normalized, "to-normal"):
		return TrainingUnknown
	case strings.Contains(normalized, "from-botnet"), strings.Contains(normalized, "from-malware"):
		return TrainingMalicious
	case strings.Contains(normalized, "from-normal"):
		return TrainingBenign
	default:
		return TrainingUnknown
	}
}

// ReadCTUBinetflow parses the comma-separated Argus text files used by CTU-13.
// Columns are selected by header because optional ToS columns vary by export.
func ReadCTUBinetflow(input io.Reader) ([]FlowLabel, error) {
	reader := csv.NewReader(input)
	reader.TrimLeadingSpace = true
	reader.FieldsPerRecord = -1
	header, err := reader.Read()
	if err != nil {
		return nil, fmt.Errorf("reading CTU label header: %w", err)
	}
	columns := make(map[string]int, len(header))
	for i, name := range header {
		columns[strings.ToLower(strings.TrimSpace(name))] = i
	}
	for _, required := range []string{"starttime", "dur", "proto", "srcaddr", "sport", "dstaddr", "dport", "label"} {
		if _, ok := columns[required]; !ok {
			return nil, fmt.Errorf("CTU label file is missing %s", required)
		}
	}
	var labels []FlowLabel
	for rowNumber := 2; ; rowNumber++ {
		record, readErr := reader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("reading CTU label row %d: %w", rowNumber, readErr)
		}
		field := func(name string) string {
			index := columns[name]
			if index >= len(record) {
				return ""
			}
			return strings.TrimSpace(record[index])
		}
		start, parseErr := parseCTUTime(field("starttime"))
		if parseErr != nil {
			return nil, fmt.Errorf("parsing CTU label row %d start time: %w", rowNumber, parseErr)
		}
		duration, parseErr := strconv.ParseFloat(field("dur"), 64)
		if parseErr != nil || duration < 0 {
			return nil, fmt.Errorf("parsing CTU label row %d duration", rowNumber)
		}
		sourcePort, parseErr := parsePort(field("sport"))
		if parseErr != nil {
			return nil, fmt.Errorf("parsing CTU label row %d source port", rowNumber)
		}
		destinationPort, parseErr := parsePort(field("dport"))
		if parseErr != nil {
			return nil, fmt.Errorf("parsing CTU label row %d destination port", rowNumber)
		}
		communityID := ""
		if _, ok := columns["communityid"]; ok {
			communityID = field("communityid")
		}
		labels = append(labels, FlowLabel{
			Start: start, End: start.Add(time.Duration(duration * float64(time.Second))),
			Protocol: strings.ToLower(field("proto")), SourceIP: field("srcaddr"), SourcePort: sourcePort,
			DestinationIP: field("dstaddr"), DestinationPort: destinationPort,
			CommunityID: communityID, SourceLabel: field("label"),
		})
	}
	return labels, nil
}

func parseCTUTime(value string) (time.Time, error) {
	for _, layout := range []string{"2006/01/02 15:04:05.999999", "2006/01/02 15:04:05.999999999", time.RFC3339Nano} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, errors.New("unsupported timestamp format")
}

func parsePort(value string) (int32, error) {
	if value == "" || value == "-" {
		return 0, nil
	}
	parsed, err := strconv.ParseUint(value, 10, 16)
	return int32(parsed), err
}
