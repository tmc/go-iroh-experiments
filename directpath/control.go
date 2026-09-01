package directpath

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ControlRequest is one inventory request sent over an authenticated control
// stream. RunID and Challenge bind every reply to one invocation.
type ControlRequest struct {
	RunID     string    `json:"run_id"`
	Challenge string    `json:"challenge"`
	Inventory Inventory `json:"inventory"`
}

// ControlReply is an inventory response sent over an authenticated control
// stream. Selection is the responder's independent reconciliation result.
type ControlReply struct {
	RunID     string     `json:"run_id"`
	Challenge string     `json:"challenge"`
	Inventory Inventory  `json:"inventory"`
	Selection *Selection `json:"selection"`
}

// RequestInventory writes request and reads one matching reply. rw must be an
// authenticated, ordered stream such as an Iroh stream. It rejects replies
// whose run binding or independently calculated selection does not match.
func RequestInventory(rw io.ReadWriter, request ControlRequest, local Inventory) (ControlReply, error) {
	if err := validateRequest(request); err != nil {
		return ControlReply{}, err
	}
	if err := json.NewEncoder(rw).Encode(request); err != nil {
		return ControlReply{}, fmt.Errorf("write inventory request: %w", err)
	}
	var reply ControlReply
	if err := json.NewDecoder(rw).Decode(&reply); err != nil {
		return ControlReply{}, fmt.Errorf("read inventory reply: %w", err)
	}
	if reply.RunID != request.RunID || reply.Challenge != request.Challenge {
		return ControlReply{}, errors.New("inventory reply does not match run binding")
	}
	var renegotiator Renegotiator
	want, _ := renegotiator.Reconcile(local, reply.Inventory)
	if !sameSelectionKind(want, reply.Selection) {
		return ControlReply{}, errors.New("inventory reply selection does not match")
	}
	return reply, nil
}

func sameSelectionKind(a, b *Selection) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Kind == b.Kind
}

// ReplyInventory reads one request, reconciles it with local, and writes the
// matching reply. It validates that the requested run has a non-empty binding.
func ReplyInventory(rw io.ReadWriter, local Inventory) (ControlRequest, *Selection, error) {
	var request ControlRequest
	if err := json.NewDecoder(rw).Decode(&request); err != nil {
		return ControlRequest{}, nil, fmt.Errorf("read inventory request: %w", err)
	}
	if err := validateRequest(request); err != nil {
		return ControlRequest{}, nil, err
	}
	var renegotiator Renegotiator
	selection, _ := renegotiator.Reconcile(local, request.Inventory)
	reply := ControlReply{
		RunID:     request.RunID,
		Challenge: request.Challenge,
		Inventory: local,
		Selection: selection,
	}
	if err := json.NewEncoder(rw).Encode(reply); err != nil {
		return ControlRequest{}, nil, fmt.Errorf("write inventory reply: %w", err)
	}
	return request, selection, nil
}

func validateRequest(request ControlRequest) error {
	if request.RunID == "" {
		return errors.New("inventory run id is empty")
	}
	if request.Challenge == "" {
		return errors.New("inventory challenge is empty")
	}
	return nil
}
