package importer

import (
	"bytes"
	"image"
	_ "image/jpeg" // registers the JPEG decoder
	_ "image/png"  // registers the PNG decoder

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
)

// decodeQR returns the text of the QR code in a PNG or JPEG. The size is checked with
// image.DecodeConfig before the pixels are decoded, so a small file declaring a huge image is
// refused without allocating it (C12). gozxing parses untrusted input: a panic inside it is
// recovered and reported as an unreadable image.
func decodeQR(data []byte) (text string, err error) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return "", errorf("the image can't be read")
	}
	if cfg.Width <= 0 || cfg.Height <= 0 {
		return "", errorf("the image can't be read")
	}
	if int64(cfg.Width)*int64(cfg.Height) > MaxImagePixels {
		return "", errorf("the image is larger than 40 megapixels")
	}
	defer func() {
		if r := recover(); r != nil {
			text, err = "", errorf("the image can't be read")
		}
	}()
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return "", errorf("the image can't be read")
	}
	bmp, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		return "", errorf("the image can't be read")
	}
	res, err := qrcode.NewQRCodeReader().Decode(bmp, map[gozxing.DecodeHintType]any{
		gozxing.DecodeHintType_TRY_HARDER: true,
	})
	if err != nil {
		// A plain screenshot of a QR code with no quiet zone sometimes only reads as a pure code.
		res, err = qrcode.NewQRCodeReader().Decode(bmp, map[gozxing.DecodeHintType]any{
			gozxing.DecodeHintType_PURE_BARCODE: true,
		})
	}
	if err != nil {
		return "", errorf("no QR code was found in the image")
	}
	return res.GetText(), nil
}
