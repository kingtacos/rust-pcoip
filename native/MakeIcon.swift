// Draws the app icon (scripts/build-login-macos.sh): two overlapping screens
// (local and remote) with a pointer on a purple rounded square (artist's pick
// 2026-10-29: the orange monitor was easy to miss in the Dock), rendered at
// every iconset size so small sizes stay crisp.
// Usage: make-icon <output.iconset>
import AppKit

let output = URL(fileURLWithPath: CommandLine.arguments[1])
try? FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)

func color(_ hex: UInt32, _ alpha: CGFloat = 1) -> NSColor {
    NSColor(srgbRed: CGFloat(hex >> 16 & 0xff) / 255, green: CGFloat(hex >> 8 & 0xff) / 255,
            blue: CGFloat(hex & 0xff) / 255, alpha: alpha)
}

/// The design on a 1024-point canvas (macOS icon grid: an 824-point body).
func draw() {
    let body = NSRect(x: 100, y: 100, width: 824, height: 824)
    let shape = NSBezierPath(roundedRect: body, xRadius: 185, yRadius: 185)
    NSGraphicsContext.saveGraphicsState()
    let shadow = NSShadow()
    shadow.shadowOffset = NSSize(width: 0, height: -10)
    shadow.shadowBlurRadius = 24
    shadow.shadowColor = NSColor.black.withAlphaComponent(0.3)
    shadow.set()
    color(0x5B1AC9).setFill()
    shape.fill()
    NSGraphicsContext.restoreGraphicsState()
    NSGradient(starting: color(0xB04BFF), ending: color(0x5B1AC9))!.draw(in: shape, angle: -90)

    // The remote screen behind, the local one in front.
    color(0xFFFFFF, 0.35).setFill()
    NSBezierPath(roundedRect: NSRect(x: 340, y: 430, width: 460, height: 320), xRadius: 40, yRadius: 40).fill()
    color(0xFFFFFF).setFill()
    NSBezierPath(roundedRect: NSRect(x: 220, y: 280, width: 460, height: 320), xRadius: 40, yRadius: 40).fill()
    color(0x2A0A5E).setFill()
    NSBezierPath(roundedRect: NSRect(x: 252, y: 312, width: 396, height: 256), xRadius: 20, yRadius: 20).fill()

    // The pointer: tip at (470, 500), pointing up-left.
    let tip = NSPoint(x: 470, y: 500), size: CGFloat = 230
    let outline: [(CGFloat, CGFloat)] = [(0, 0), (0, -1.0), (0.24, -0.78), (0.40, -1.12), (0.53, -1.06), (0.38, -0.72), (0.70, -0.72)]
    let pointer = NSBezierPath()
    for (index, point) in outline.enumerated() {
        let at = NSPoint(x: tip.x + point.0 * size, y: tip.y + point.1 * size)
        if index == 0 { pointer.move(to: at) } else { pointer.line(to: at) }
    }
    pointer.close()
    pointer.lineJoinStyle = .round
    pointer.lineWidth = 26
    color(0x2A0A5E).setStroke()
    pointer.stroke()
    color(0xFFC93D).setFill()
    pointer.fill()
}

for (points, scale) in [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2), (256, 1), (256, 2), (512, 1), (512, 2)] {
    let pixels = points * scale
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels, bitsPerSample: 8,
                               samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                               bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    NSGraphicsContext.current?.imageInterpolation = .high
    let transform = NSAffineTransform()
    transform.scale(by: CGFloat(pixels) / 1024)
    transform.concat()
    draw()
    NSGraphicsContext.restoreGraphicsState()
    let name = scale == 1 ? "icon_\(points)x\(points).png" : "icon_\(points)x\(points)@2x.png"
    try rep.representation(using: .png, properties: [:])!.write(to: output.appendingPathComponent(name))
}
