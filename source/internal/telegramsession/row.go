package telegramsession

import "cleanroom/lolc2-hunt/internal/output"

// Row is one chat message exported as command_timeline input.
type Row struct {
	ParsedCommand    string
	Content          string
	EvidencePath     string
	TimestampUTC     string
	Direction        string
	ShellReply       string
	ShellReplySHA256 string
	Attachments      []output.Attachment
}