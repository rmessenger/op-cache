import AppKit

enum MenuCacheIcon {
    static func image(_ lifetime: CacheLifetime?) -> NSImage? {
        guard let lifetime else {
            let tint = NSImage.SymbolConfiguration(paletteColors: [.systemRed])
            let image = NSImage(systemSymbolName: "xmark.circle", accessibilityDescription: "Cache unavailable")?
                .withSymbolConfiguration(tint)
            image?.isTemplate = false
            return image
        }

        let image = NSImage(size: NSSize(width: 16, height: 16), flipped: false) { bounds in
            let track = NSBezierPath(ovalIn: bounds.insetBy(dx: 2.5, dy: 2.5))
            track.lineWidth = 1.75
            NSColor.tertiaryLabelColor.setStroke()
            track.stroke()

            let arc = NSBezierPath()
            if lifetime.remaining >= 1 {
                arc.append(track)
            } else {
                arc.appendArc(withCenter: NSPoint(x: bounds.midX, y: bounds.midY), radius: track.bounds.width / 2,
                              startAngle: 90, endAngle: 90 - 360 * lifetime.remaining, clockwise: true)
            }
            arc.lineWidth = track.lineWidth
            arc.lineCapStyle = .round
            (lifetime.isLow ? NSColor.systemRed : NSColor.systemBlue).setStroke()
            arc.stroke()
            return true
        }
        let percent = max(1, Int((lifetime.remaining * 100).rounded()))
        image.accessibilityDescription = "\(percent)% cache lifetime remaining"
        return image
    }
}
