package vault

import (
	"github.com/skip2/go-qrcode"
)

// QRMatrix encodes content into a 2D boolean module matrix (true = dark module)
// so frontends can render crisp SVG QR codes without HTML injection.
func QRMatrix(content string) ([][]bool, error) {
	q, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return nil, err
	}
	return q.Bitmap(), nil
}
