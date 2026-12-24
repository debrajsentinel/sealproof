import SwiftUI

@main
struct SealProofApp: App {
    @StateObject private var localeStore = LocaleStore()
    @State private var deepLinkLogId: String?

    var body: some Scene {
        WindowGroup {
            ContentView(deepLinkLogId: $deepLinkLogId)
                .environmentObject(localeStore)
                .preferredColorScheme(.dark)
                .onOpenURL { url in
                    if url.host == "sealproof.pages.dev",
                       url.path.hasPrefix("/verify/") {
                        deepLinkLogId = url.lastPathComponent
                    }
                }
        }
    }
}
