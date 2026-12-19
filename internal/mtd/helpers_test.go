package mtd

import (
	"context"
	"os"
	"time"
)

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o644)
}
