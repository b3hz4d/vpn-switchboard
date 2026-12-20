import SwiftUI

/// Same as SwiftUI's `@State`.
///
/// In the macOS 27 SDK `@State` is a compiler macro whose plugin ships only with Xcode, so
/// a Command Line Tools build can't expand it. This wraps the underlying `State` type
/// directly and builds with either toolchain.
@propertyWrapper
struct ViewState<Value>: DynamicProperty {
    private var storage: SwiftUI.State<Value>

    init(wrappedValue: Value) {
        storage = SwiftUI.State(initialValue: wrappedValue)
    }

    var wrappedValue: Value {
        get { storage.wrappedValue }
        nonmutating set { storage.wrappedValue = newValue }
    }

    var projectedValue: Binding<Value> { storage.projectedValue }
}
