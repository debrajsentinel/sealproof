import SwiftUI

enum SealColors {
    static let base = Color(hex: 0x000000)
    static let card = Color(hex: 0x181818)
    static let panel = Color(hex: 0x1F1F1F)
    static let subtle = Color(hex: 0x272727)
    static let strong = Color(hex: 0x313131)
    static let obsidian = Color(hex: 0x131209)
    static let inkPrimary = Color(hex: 0xFFFFFF)
    static let inkSecondary = Color(hex: 0xB3B3B3)
    static let inkMuted = Color(hex: 0x8A8A8A)
    static let inkFaint = Color(hex: 0x525252)
}

extension Color {
    init(hex: UInt32, opacity: Double = 1.0) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: opacity)
    }
}

struct SealCard<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            content
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(SealColors.card)
        .overlay(
            RoundedRectangle(cornerRadius: 16)
                .stroke(SealColors.subtle, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }
}
