package main

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

const maxParkedImageLabels = 256

func parkedToolImageDigest(block map[string]any) ([32]byte, bool) {
	data, _ := block["data"].(string)
	mime, _ := block["mimeType"].(string)
	if block["type"] != "image" || data == "" || mime == "" {
		return [32]byte{}, false
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte(mime))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(data))
	var digest [32]byte
	hash.Sum(digest[:0])
	return digest, true
}

func parkedToolImageLabel(digest [32]byte) string {
	return fmt.Sprintf("image-%x", digest[:12])
}

func labelParkedToolImages(blocks []map[string]any) []map[string]any {
	labelled := make([]map[string]any, 0, len(blocks)+1)
	seen := make(map[[32]byte]bool)
	for _, block := range blocks {
		if digest, ok := parkedToolImageDigest(block); ok {
			if seen[digest] {
				continue
			}
			seen[digest] = true
			labelled = append(labelled, map[string]any{"type": "text", "text": "Attachment " + parkedToolImageLabel(digest) + ":"})
		}
		labelled = append(labelled, block)
	}
	return append(labelled, map[string]any{
		"type": "text",
		"text": "The tool results above were delivered by the host. Use the attached images to continue the task; do not repeat a completed tool call just to obtain its attachment.",
	})
}

func (s *AcpProjectSession) clearParkedToolImagesLocked() {
	s.parkedImageSessionID = ""
	s.parkedImageLabels = nil
}

func (s *AcpProjectSession) rememberParkedToolImages(sid string, blocks []map[string]any) {
	if s == nil || sid == "" {
		return
	}
	labels := make(map[[32]byte]struct{})
	for _, block := range blocks {
		if digest, ok := parkedToolImageDigest(block); ok {
			labels[digest] = struct{}{}
		}
	}
	if len(labels) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.SessionID == sid {
		if s.parkedImageSessionID == sid {
			for digest := range s.parkedImageLabels {
				if len(labels) >= maxParkedImageLabels {
					break
				}
				labels[digest] = struct{}{}
			}
		}
		s.parkedImageSessionID = sid
		s.parkedImageLabels = labels
	}
}

// Replace image bytes with references only when every attachment in the batch
// is already in this session. A mixed batch needs one native handoff.
func (s *AcpProjectSession) referenceDeliveredToolImages(sid string, results []ToolResultInput) bool {
	s.mu.Lock()
	labelledSession := sid != "" && sid == s.SessionID && sid == s.parkedImageSessionID
	known := s.parkedImageLabels
	s.mu.Unlock()
	if !labelledSession {
		return false
	}
	// Maps are replaced, never mutated after publication. Hashing large images
	// therefore need not hold the session lock.
	references := make([][]string, len(results))
	for i, result := range results {
		for _, block := range result.Images {
			digest, ok := parkedToolImageDigest(block)
			if _, found := known[digest]; !ok || !found {
				return false
			}
			references[i] = append(references[i], parkedToolImageLabel(digest))
		}
	}
	for i, labels := range references {
		if len(labels) == 0 {
			continue
		}
		note := "The image bytes are identical to prior attachment(s) in this session: " +
			strings.Join(labels, ", ") + ". Use those attachments for this tool result."
		if strings.TrimSpace(results[i].Content) == "" {
			results[i].Content = note
		} else {
			results[i].Content += "\n\n" + note
		}
		results[i].Images = nil
	}
	return true
}
