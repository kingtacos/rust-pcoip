// Render the Claude overlay's chat view (native/ClaudeChatView.swift) with
// sample content to PNG files, light and dark, for checking its look without
// a person at the screen:
//
//   cp scripts/render_overlay_preview.swift DIR/main.swift
//   swiftc -O native/ClaudeChatView.swift native/ClaudeSidebar.swift native/ClaudeMarkdown.swift DIR/main.swift -o DIR/overlay-preview
//   DIR/overlay-preview OUTPUT_DIRECTORY
import AppKit

let output = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "."
let app = NSApplication.shared
app.setActivationPolicy(.prohibited)

func render(_ appearance: NSAppearance.Name, to path: String) {
    let size = NSSize(width: 600, height: 760)
    let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.borderless],
                          backing: .buffered, defer: false)
    window.appearance = NSAppearance(named: appearance)
    let background = NSView(frame: NSRect(origin: .zero, size: size))
    background.wantsLayer = true
    // The real panel sits on a frosted sidebar material; paint its base colour.
    NSAppearance(named: appearance)?.performAsCurrentDrawingAppearance {
        background.layer?.backgroundColor = NSColor.windowBackgroundColor.cgColor
    }
    window.contentView = background
    let chat = ChatView(frame: background.bounds)
    chat.autoresizingMask = [.width, .height]
    background.addSubview(chat)

    chat.setHeader(project: "Houdini-Session-Tools", detail: "this chat")
    chat.addDivider("Earlier in this chat")
    chat.addUser("Which nodes in /obj/rig are the slowest to cook?")
    chat.addAssistant("The **scatter** chain dominates: `scatter1` takes most of the cook.")
    chat.addDivider("Now")
    chat.addUser("Make the scatter count procedural from the area, and explain the change.")
    chat.startTool(id: "a", name: "mcp__houdini_session__inspect_nodes", summary: "/obj/rig/scatter1")
    chat.finishTool(id: "a", ok: true, detail: "scatter1: npts=5000, relaxiterations=10")
    chat.startTool(id: "b", name: "mcp__houdini_session__check_vex", summary: "i@npts = int(ch(\"density\") * area);")
    chat.finishTool(id: "b", ok: false, detail: "Undefined variable area")
    chat.addAssistant("""
    ## Procedural scatter count
    I tied the count to the surface area so density stays constant:
    - **density** is a new spare parameter (points per unit²)
    - the count is computed in a *Measure* → wrangle pair

    ```vex
    float area = detail(0, "area");
    i@npts = int(chf("density") * area);
    ```
    Use `density` on the HDA to tune it.
    """)
    chat.startTool(id: "c", name: "mcp__houdini_session__edit", summary: "/obj/rig/scatter1")
    chat.setWorking(true, label: "Using Houdini · edit…")
    chat.setContext("/obj/rig/scatter1")
    chat.setAllowTools(true)
    chat.setFooter("12.4 s · $0.084 this chat")
    chat.setUsage(.init(session: 0.42, sessionResets: Date().addingTimeInterval(7200), weekly: 0.17,
                        weeklyResets: Date().addingTimeInterval(200_000), context: 0.07, contextWindow: 1_000_000, asOf: Date()))

    window.layoutIfNeeded()
    chat.layoutSubtreeIfNeeded()
    chat.scrollToBottom()
    background.layoutSubtreeIfNeeded()
    background.display()
    guard let bitmap = background.bitmapImageRepForCachingDisplay(in: background.bounds) else { return }
    NSAppearance(named: appearance)?.performAsCurrentDrawingAppearance {
        background.cacheDisplay(in: background.bounds, to: bitmap)
    }
    if let png = bitmap.representation(using: .png, properties: [:]) {
        try? png.write(to: URL(fileURLWithPath: path))
        print("wrote \(path)")
    }
}

render(.aqua, to: output + "/overlay-light.png")
render(.darkAqua, to: output + "/overlay-dark.png")
