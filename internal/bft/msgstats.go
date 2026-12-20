package bft

import "sync/atomic"

// MessageTypes lists the replica-to-replica protocol message types, in protocol order.
var MessageTypes = []string{MsgPrePrepare, MsgPrepare, MsgCommit, MsgCheckpoint, MsgViewChange, MsgNewView}

// msgCounter counts protocol messages by type. It is lock-free because broadcasts happen
// both with and without the replica mutex held. The zero value is ready to use.
type msgCounter struct {
	counts [6]atomic.Uint64
}

func msgTypeIndex(typ string) int {
	for i, t := range MessageTypes {
		if t == typ {
			return i
		}
	}
	return -1
}

func (c *msgCounter) add(typ string, n uint64) {
	if i := msgTypeIndex(typ); i >= 0 {
		c.counts[i].Add(n)
	}
}

func (c *msgCounter) snapshot() map[string]uint64 {
	out := make(map[string]uint64, len(MessageTypes))
	for i, t := range MessageTypes {
		out[t] = c.counts[i].Load()
	}
	return out
}

// MessageCounts returns how many protocol messages this replica has sent to other replicas
// (one per recipient, so a broadcast counts n - 1) and received from them (every message that
// reached POST /bft/message with a known type, including the ones later rejected), by type.
// They measure the O(n^2) message cost of the protocol (scripts/run_bft_benchmark.sh).
func (r *Replica) MessageCounts() (sent, received map[string]uint64) {
	return r.sentMsgs.snapshot(), r.recvMsgs.snapshot()
}
