import { useMemo } from "react";
import QRCode from "qrcode";

/**
 * Pure local React SVG QR renderer.
 * Never contacts any external QR service, never uses data: URLs, and never renders raw HTML.
 */
export function QrCodeSvg({ value, label = "Authenticator QR code" }: { value: string; label?: string }) {
  const matrix = useMemo(() => {
    if (!value) return null;
    const qr = QRCode.create(value, { errorCorrectionLevel: "M" });
    return {
      size: qr.modules.size,
      data: qr.modules.data,
    };
  }, [value]);

  if (!matrix) {
    return null;
  }

  const quiet = 4;
  const total = matrix.size + quiet * 2;
  const cells: Array<{ x: number; y: number }> = [];
  for (let y = 0; y < matrix.size; y += 1) {
    for (let x = 0; x < matrix.size; x += 1) {
      if (matrix.data[y * matrix.size + x]) {
        cells.push({ x: x + quiet, y: y + quiet });
      }
    }
  }

  return (
    <div className="qr-surface">
      <svg
        role="img"
        aria-label={label}
        viewBox={`0 0 ${total} ${total}`}
        width={196}
        height={196}
        shapeRendering="crispEdges"
      >
        <rect width={total} height={total} fill="#ffffff" />
        {cells.map((cell) => (
          <rect
            key={`${cell.x}-${cell.y}`}
            x={cell.x}
            y={cell.y}
            width={1}
            height={1}
            fill="#0b1016"
          />
        ))}
      </svg>
    </div>
  );
}
