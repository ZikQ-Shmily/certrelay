package deploy

import (
	"crypto/sha256"
	"fmt"
)

func sums(chain, privateKey []byte) []byte {
	return fmt.Appendf(nil, "%x  fullchain.pem\n%x  privkey.pem\n", sha256.Sum256(chain), sha256.Sum256(privateKey))
}
