import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { QrCodeSvg } from "../components/QrCodeSvg";

describe("QrCodeSvg", () => {
  it("renders a purely local SVG QR matrix with no external URLs or data URIs", () => {
    const { container } = render(
      <QrCodeSvg value="otpauth://totp/BreachLab:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=BreachLab" />,
    );
    const svg = screen.getByRole("img", { name: /authenticator qr code/i });
    expect(svg.tagName.toLowerCase()).toBe("svg");
    expect(svg.querySelectorAll("rect").length).toBeGreaterThan(50);
    expect(container.querySelector("img")).toBeNull();
    expect(container.innerHTML).not.toMatch(/https?:\/\//i);
    expect(container.innerHTML).not.toMatch(/data:image/i);
  });
});
