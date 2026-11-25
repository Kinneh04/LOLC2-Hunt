package telegramsession

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/gotd/td/session"
	"github.com/gotd/td/telegram"
	"github.com/gotd/td/tg"

	"cleanroom/lolc2-hunt/internal/detect"
	"cleanroom/lolc2-hunt/internal/hunt"
	"cleanroom/lolc2-hunt/internal/output"
)

const (
	defaultAPIID      = 2040
	defaultAPIHash    = "b18441a1ff607e10a989891a5462e627"
	collectTimeout    = 60 * time.Second
	savedMsgLimit     = 1000
	dialogMsgLimit    = 500
	maxMediaBytes     = 10 << 20 // 10 MiB per photo/document
	maxMediaPerSess   = 50
	mediaDownloadPart = 512 * 1024
)

type bundleSink interface {
	WriteBytes(relPath string, data []byte) error
	WriteJSON(relPath string, v any) error
	WriteJSONL(relPath string, rows []any) error
}

type sessionBundle struct {
	prefix     string
	sink       bundleSink
	mediaCount int
}

// PullFromRecoveredSessions dumps MTProto chats for each unique string_session.
func PullFromRecoveredSessions(runID string, secrets []hunt.RecoveredSecret, sink bundleSink) ([]Row, []string) {
	sessions := groupTelegramSessions(secrets)
	if len(sessions) == 0 {
		return nil, nil
	}
	var rows []Row
	var errs []string
	seenSess := map[string]struct{}{}
	for _, sess := range sessions {
		if _, ok := seenSess[sess.session]; ok {
			continue
		}
		seenSess[sess.session] = struct{}{}
		sessRows, err := collectOneSession(runID, sess, sink)
		if err != nil {
			errs = append(errs, "telegram: "+err.Error())
			continue
		}
		rows = append(rows, sessRows...)
	}
	return rows, errs
}

type tgSessionCreds struct {
	session  string
	apiID    int
	apiHash  string
	pid      int
	procName string
}

func groupTelegramSessions(secrets []hunt.RecoveredSecret) []tgSessionCreds {
	byPID := map[int]*tgSessionCreds{}
	var order []int
	for _, s := range secrets {
		if s.Platform != "telegram" {
			continue
		}
		switch s.CredType {
		case "string_session":
			if !detect.ValidTelethonStringSession(s.Value) {
				continue
			}
			if byPID[s.ProcessPID] == nil {
				byPID[s.ProcessPID] = &tgSessionCreds{pid: s.ProcessPID, procName: s.ProcessName}
				order = append(order, s.ProcessPID)
			}
			byPID[s.ProcessPID].session = s.Value
		case "api_id":
			if byPID[s.ProcessPID] == nil {
				byPID[s.ProcessPID] = &tgSessionCreds{pid: s.ProcessPID, procName: s.ProcessName}
				order = append(order, s.ProcessPID)
			}
			if id, err := strconv.Atoi(strings.TrimSpace(s.Value)); err == nil {
				byPID[s.ProcessPID].apiID = id
			}
		case "api_hash":
			if byPID[s.ProcessPID] == nil {
				byPID[s.ProcessPID] = &tgSessionCreds{pid: s.ProcessPID, procName: s.ProcessName}
				order = append(order, s.ProcessPID)
			}
			byPID[s.ProcessPID].apiHash = strings.TrimSpace(s.Value)
		}
	}
	var out []tgSessionCreds
	seenPID := map[int]struct{}{}
	for _, pid := range order {
		if _, ok := seenPID[pid]; ok {
			continue
		}
		seenPID[pid] = struct{}{}
		c := byPID[pid]
		if c == nil || c.session == "" {
			continue
		}
		out = append(out, *c)
	}
	// Also match sessions without PID grouping (global orphan session).
	for _, s := range secrets {
		if s.Platform == "telegram" && s.CredType == "string_session" && detect.ValidTelethonStringSession(s.Value) {
			found := false
			for _, x := range out {
				if x.session == s.Value {
					found = true
					break
				}
			}
			if !found {
				out = append(out, tgSessionCreds{session: s.Value, pid: s.ProcessPID, procName: s.ProcessName})
			}
		}
	}
	return out
}

func collectOneSession(runID string, creds tgSessionCreds, sink bundleSink) ([]Row, error) {
	apiID := creds.apiID
	apiHash := creds.apiHash
	if apiID == 0 {
		apiID = defaultAPIID
	}
	if apiHash == "" {
		apiHash = defaultAPIHash
	}
	sess8 := sha256.Sum256([]byte(creds.session))
	prefix := fmt.Sprintf("telegram/session_%s", hex.EncodeToString(sess8[:4]))
	b := sessionBundle{prefix: prefix, sink: sink}

	ctx, cancel := context.WithTimeout(context.Background(), collectTimeout)
	defer cancel()

	sessData, err := session.TelethonSession(creds.session)
	if err != nil {
		return nil, fmt.Errorf("telethon session parse: %w", err)
	}
	storage := new(session.StorageMemory)
	loader := session.Loader{Storage: storage}
	if err := loader.Save(ctx, sessData); err != nil {
		return nil, err
	}
	client := telegram.NewClient(apiID, apiHash, telegram.Options{SessionStorage: storage})

	var outRows []Row
	err = client.Run(ctx, func(ctx context.Context) error {
		api := client.API()
		self, err := api.UsersGetUsers(ctx, []tg.InputUserClass{&tg.InputUserSelf{}})
		if err != nil {
			return err
		}
		if sink != nil {
			me := map[string]any{"users": self}
			_ = sink.WriteJSON(prefix+"/me.json", me)
		}

		dialogs, err := fetchDialogs(ctx, api)
		if err != nil {
			return err
		}
		if sink != nil {
			_ = sink.WriteJSON(prefix+"/dialogs.json", dialogs)
		}

		savedRows, err := fetchPeerHistory(ctx, api, &tg.InputPeerSelf{}, "saved_messages", savedMsgLimit, &b)
		if err != nil {
			return err
		}
		outRows = append(outRows, savedRows...)

		for _, d := range dialogs {
			peer, slug, ok := dialogPeer(d)
			if !ok || slug == "saved_messages" {
				continue
			}
			peerRows, err := fetchPeerHistory(ctx, api, peer, slug, dialogMsgLimit, &b)
			if err != nil {
				continue
			}
			outRows = append(outRows, peerRows...)
		}
		_ = runID
		return nil
	})
	if err != nil {
		return outRows, err
	}
	var saved, other []Row
	for _, r := range outRows {
		if strings.Contains(r.EvidencePath, "saved_messages") {
			saved = append(saved, r)
		} else {
			other = append(other, r)
		}
	}
	saved = pairOperatorReplies(saved)
	return append(saved, other...), nil
}

func fetchDialogs(ctx context.Context, api *tg.Client) ([]tg.DialogClass, error) {
	var all []tg.DialogClass
	offsetDate := 0
	offsetID := 0
	var offsetPeer tg.InputPeerClass = &tg.InputPeerEmpty{}
	for pages := 0; pages < 20; pages++ {
		res, err := api.MessagesGetDialogs(ctx, &tg.MessagesGetDialogsRequest{
			OffsetDate: offsetDate,
			OffsetID:   offsetID,
			OffsetPeer: offsetPeer,
			Limit:      100,
		})
		if err != nil {
			return all, err
		}
		var dialogs []tg.DialogClass
		switch v := res.(type) {
		case *tg.MessagesDialogs:
			dialogs = v.Dialogs
		case *tg.MessagesDialogsSlice:
			dialogs = v.Dialogs
		default:
			return all, nil
		}
		if len(dialogs) == 0 {
			break
		}
		all = append(all, dialogs...)
		last := dialogs[len(dialogs)-1]
		if d, ok := last.(*tg.Dialog); ok {
			offsetDate = d.TopMessage
			offsetID = d.TopMessage
			if p, ok := d.Peer.(*tg.PeerUser); ok {
				offsetPeer = &tg.InputPeerUser{UserID: p.UserID, AccessHash: 0}
			}
		}
		if len(dialogs) < 100 {
			break
		}
	}
	return all, nil
}

func dialogPeer(d tg.DialogClass) (tg.InputPeerClass, string, bool) {
	dlg, ok := d.(*tg.Dialog)
	if !ok {
		return nil, "", false
	}
	switch p := dlg.Peer.(type) {
	case *tg.PeerUser:
		return &tg.InputPeerUser{UserID: p.UserID}, fmt.Sprintf("user_%d", p.UserID), true
	case *tg.PeerChat:
		return &tg.InputPeerChat{ChatID: p.ChatID}, fmt.Sprintf("chat_%d", p.ChatID), true
	case *tg.PeerChannel:
		return &tg.InputPeerChannel{ChannelID: p.ChannelID}, fmt.Sprintf("channel_%d", p.ChannelID), true
	default:
		return nil, "", false
	}
}

type chatRecord struct {
	ID           int                 `json:"id"`
	TimestampUTC string              `json:"timestamp_utc,omitempty"`
	Out          bool                `json:"out"`
	Text         string              `json:"text,omitempty"`
	Direction    string              `json:"direction,omitempty"`
	MediaType    string              `json:"media_type,omitempty"`
	ReplyToMsgID int                 `json:"reply_to_msg_id,omitempty"`
	EvidencePath string              `json:"evidence_path,omitempty"`
	Attachments  []output.Attachment `json:"attachments,omitempty"`
}

func sanitizeMediaName(name string) string {
	name = strings.TrimSpace(name)
	if idx := strings.LastIndexAny(name, `/\`); idx >= 0 {
		name = name[idx+1:]
	}
	var sb strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_':
			sb.WriteRune(r)
		default:
			sb.WriteByte('_')
		}
	}
	out := strings.Trim(sb.String(), "._")
	if out == "" {
		return "media.bin"
	}
	return out
}

func downloadMTProtoFile(ctx context.Context, api *tg.Client, loc tg.InputFileLocationClass, maxBytes int64) ([]byte, error) {
	var out []byte
	var offset int64
	for offset < maxBytes {
		res, err := api.UploadGetFile(ctx, &tg.UploadGetFileRequest{
			Location: loc,
			Offset:   offset,
			Limit:    mediaDownloadPart,
		})
		if err != nil {
			return nil, err
		}
		f, ok := res.(*tg.UploadFile)
		if !ok || len(f.Bytes) == 0 {
			break
		}
		out = append(out, f.Bytes...)
		if int64(len(out)) > maxBytes {
			return nil, fmt.Errorf("media exceeds %d bytes", maxBytes)
		}
		offset += int64(len(f.Bytes))
		if len(f.Bytes) < mediaDownloadPart {
			break
		}
	}
	return out, nil
}

func collectMessageMedia(ctx context.Context, api *tg.Client, slug string, msg *tg.Message, b *sessionBundle) (string, []output.Attachment) {
	if msg == nil || msg.Media == nil {
		return "", nil
	}
	switch m := msg.Media.(type) {
	case *tg.MessageMediaPhoto:
		photo, ok := m.Photo.(*tg.Photo)
		if !ok {
			return "photo", nil
		}
		bestThumb := ""
		for _, sz := range photo.Sizes {
			switch s := sz.(type) {
			case *tg.PhotoSize:
				bestThumb = s.Type
			case *tg.PhotoSizeProgressive:
				bestThumb = s.Type
			}
		}
		if bestThumb == "" {
			return "photo", nil
		}
		fname := fmt.Sprintf("photo_%d.jpg", photo.ID)
		att := output.Attachment{Filename: fname, ContentType: "image/jpeg"}
		if b != nil && b.sink != nil && b.mediaCount < maxMediaPerSess {
			loc := &tg.InputPhotoFileLocation{
				ID:            photo.ID,
				AccessHash:    photo.AccessHash,
				FileReference: photo.FileReference,
				ThumbSize:     bestThumb,
			}
			if data, err := downloadMTProtoFile(ctx, api, loc, maxMediaBytes); err == nil && len(data) > 0 {
				relPath := fmt.Sprintf("%s/media/%s_msg_%d_%s", b.prefix, slug, msg.ID, fname)
				if err := b.sink.WriteBytes(relPath, data); err == nil {
					b.mediaCount++
					att.SizeBytes = int64(len(data))
					att.SHA256 = sha256Bytes(data)
					att.BundlePath = relPath
				}
			}
		}
		return "photo", []output.Attachment{att}
	case *tg.MessageMediaDocument:
		doc, ok := m.Document.(*tg.Document)
		if !ok {
			return "document", nil
		}
		fname := fmt.Sprintf("doc_%d.bin", doc.ID)
		for _, attr := range doc.Attributes {
			if fn, ok := attr.(*tg.DocumentAttributeFilename); ok && strings.TrimSpace(fn.FileName) != "" {
				fname = sanitizeMediaName(fn.FileName)
				break
			}
		}
		att := output.Attachment{
			Filename:    fname,
			ContentType: doc.MimeType,
			SizeBytes:   doc.Size,
		}
		if b != nil && b.sink != nil && b.mediaCount < maxMediaPerSess && doc.Size <= maxMediaBytes {
			loc := &tg.InputDocumentFileLocation{
				ID:            doc.ID,
				AccessHash:    doc.AccessHash,
				FileReference: doc.FileReference,
			}
			if data, err := downloadMTProtoFile(ctx, api, loc, maxMediaBytes); err == nil && len(data) > 0 {
				relPath := fmt.Sprintf("%s/media/%s_msg_%d_%s", b.prefix, slug, msg.ID, fname)
				if err := b.sink.WriteBytes(relPath, data); err == nil {
					b.mediaCount++
					att.SizeBytes = int64(len(data))
					att.SHA256 = sha256Bytes(data)
					att.BundlePath = relPath
				}
			}
		}
		return "document", []output.Attachment{att}
	default:
		return "", nil
	}
}

func sha256Bytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func fetchPeerHistory(ctx context.Context, api *tg.Client, peer tg.InputPeerClass, slug string, limit int, b *sessionBundle) ([]Row, error) {
	var records []chatRecord
	var rows []Row
	offsetID := 0
	remaining := limit
	for remaining > 0 {
		batch := 100
		if batch > remaining {
			batch = remaining
		}
		res, err := api.MessagesGetHistory(ctx, &tg.MessagesGetHistoryRequest{
			Peer:     peer,
			OffsetID: offsetID,
			Limit:    batch,
		})
		if err != nil {
			break
		}
		msgs := extractMessages(res)
		if len(msgs) == 0 {
			break
		}
		minID := 0
		for _, msg := range msgs {
			if msg.ID <= 0 {
				continue
			}
			if minID == 0 || msg.ID < minID {
				minID = msg.ID
			}
			text := strings.TrimSpace(msg.Message)
			ts := messageTime(msg)
			dir := directionForMessage(msg, text)
			evidence := fmt.Sprintf("telegram:%s:msg-%d", slug, msg.ID)
			mediaType, atts := collectMessageMedia(ctx, api, slug, msg, b)
			rec := chatRecord{
				ID:           msg.ID,
				TimestampUTC: ts,
				Out:          msg.Out,
				Text:         text,
				Direction:    dir,
				MediaType:    mediaType,
				EvidencePath: evidence,
				Attachments:  atts,
			}
			if msg.ReplyTo != nil {
				if r, ok := msg.ReplyTo.(*tg.MessageReplyHeader); ok {
					rec.ReplyToMsgID = r.ReplyToMsgID
				}
			}
			records = append(records, rec)
			parsed := text
			if strings.HasPrefix(text, ".") || strings.HasPrefix(text, "/") {
				parsed = normalizeTelegramCmd(text)
			} else if parsed == "" && len(atts) > 0 {
				parsed = "[attachment] " + atts[0].Filename
			}
			rows = append(rows, Row{
				ParsedCommand: parsed,
				Content:       text,
				EvidencePath:  evidence,
				TimestampUTC:  ts,
				Direction:     dir,
				Attachments:   atts,
			})
		}
		if minID <= 1 {
			break
		}
		offsetID = minID
		remaining -= len(msgs)
		if len(msgs) < batch {
			break
		}
	}
	if b != nil && b.sink != nil && len(records) > 0 {
		anyRows := make([]any, len(records))
		for i, r := range records {
			anyRows[i] = r
		}
		_ = b.sink.WriteJSONL(b.prefix+"/chats/"+slug+".jsonl", anyRows)
	}
	return rows, nil
}

func extractMessages(msgs tg.MessagesMessagesClass) []*tg.Message {
	var out []*tg.Message
	switch v := msgs.(type) {
	case *tg.MessagesMessages:
		for _, m := range v.Messages {
			if msg, ok := m.(*tg.Message); ok {
				out = append(out, msg)
			}
		}
	case *tg.MessagesMessagesSlice:
		for _, m := range v.Messages {
			if msg, ok := m.(*tg.Message); ok {
				out = append(out, msg)
			}
		}
	case *tg.MessagesChannelMessages:
		for _, m := range v.Messages {
			if msg, ok := m.(*tg.Message); ok {
				out = append(out, msg)
			}
		}
	}
	return out
}

func messageTime(msg *tg.Message) string {
	if msg.Date == 0 {
		return ""
	}
	return time.Unix(int64(msg.Date), 0).UTC().Format(time.RFC3339Nano)
}

func directionForMessage(msg *tg.Message, text string) string {
	if strings.HasPrefix(text, "[teley-l3]") {
		return "outbound_implant"
	}
	if msg.Out {
		if strings.HasPrefix(text, ".") || strings.HasPrefix(text, "/") {
			return "inbound_operator"
		}
		return "outbound_user"
	}
	return "inbound_peer"
}

func normalizeTelegramCmd(text string) string {
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "/") {
		parts := strings.SplitN(text, " ", 2)
		cmd := parts[0]
		if at := strings.IndexByte(cmd, '@'); at > 1 {
			cmd = cmd[:at]
		}
		if len(parts) == 2 {
			return cmd + " " + strings.TrimSpace(parts[1])
		}
		return cmd
	}
	return text
}

func pairOperatorReplies(rows []Row) []Row {
	for i := range rows {
		if rows[i].Direction != "inbound_operator" {
			continue
		}
		for j := i + 1; j < len(rows) && j < i+5; j++ {
			if rows[j].Direction == "outbound_implant" || strings.HasPrefix(rows[j].Content, "[teley-l3]") {
				reply := strings.TrimPrefix(strings.TrimSpace(rows[j].Content), "[teley-l3]")
				reply = strings.TrimSpace(reply)
				rows[i].ShellReply = reply
				rows[i].ShellReplySHA256 = sha256Hex(reply)
				break
			}
			if rows[j].Direction == "inbound_operator" {
				break
			}
		}
	}
	return rows
}

func sha256Hex(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}