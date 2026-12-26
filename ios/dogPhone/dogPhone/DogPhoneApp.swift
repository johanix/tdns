//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import SwiftUI

@main
struct DogPhoneApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            MainView().environment(model)
        }
    }
}
