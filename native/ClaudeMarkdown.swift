import AppKit

/// Markdown for Claude's replies, typeset after Enchanted's theme (MarkdownUI):
/// 14 pt text with room between paragraphs, headings with a rule under the
/// first two levels, lists with hanging indents (nested and numbered), inline
/// code as a tinted chip, quotes with a bar, tables, rules, and code blocks
/// with a header, Copy, syntax colours and sideways scrolling.
enum Markdown {
    enum Block: Equatable {
        case text(String)
        case heading(Int, String)
        case code(String, String)
        case quote(String)
        case table([[String]])
        case rule
    }

    static let bodySize: CGFloat = 14

    // MARK: Blocks

    static func blocks(_ text: String) -> [Block] {
        var blocks: [Block] = []
        var prose: [String] = []
        var quote: [String] = []
        var table: [String] = []
        var code: [String]?
        var language = ""
        func flushProse() {
            let body = prose.joined(separator: "\n").trimmingCharacters(in: .newlines)
            if !body.isEmpty { blocks.append(.text(body)) }
            prose = []
        }
        func flushQuote() {
            if !quote.isEmpty { blocks.append(.quote(quote.joined(separator: "\n"))) }
            quote = []
        }
        func flushTable() {
            guard !table.isEmpty else { return }
            let rows = table.filter { !isTableDivider($0) }.map(cells)
            if table.count >= 2, isTableDivider(table[1]) {
                blocks.append(.table(rows))
            } else {
                prose += table  // pipes without a header divider: plain text
            }
            table = []
        }
        for raw in text.components(separatedBy: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if code != nil {
                if line.hasPrefix("```") {
                    blocks.append(.code(language, code!.joined(separator: "\n")))
                    code = nil
                } else {
                    code!.append(raw)
                }
                continue
            }
            if line.hasPrefix("```") {
                flushTable(); flushQuote(); flushProse()
                language = String(line.dropFirst(3)).trimmingCharacters(in: .whitespaces)
                code = []
                continue
            }
            if line.hasPrefix("|") {
                flushQuote()
                if table.isEmpty { flushProse() }
                table.append(line)
                continue
            }
            flushTable()
            if line.hasPrefix(">") {
                flushProse()
                quote.append(String(line.dropFirst()).trimmingCharacters(in: .whitespaces))
                continue
            }
            flushQuote()
            let hashes = line.prefix { $0 == "#" }.count
            if hashes > 0, hashes <= 6, line.dropFirst(hashes).hasPrefix(" ") {
                flushProse()
                blocks.append(.heading(hashes, String(line.dropFirst(hashes + 1))))
                continue
            }
            if line.count >= 3, Set(line.replacingOccurrences(of: " ", with: "")).count == 1,
               let mark = line.first, "-*_".contains(mark) {
                flushProse()
                blocks.append(.rule)
                continue
            }
            prose.append(raw)
        }
        if let open = code { blocks.append(.code(language, open.joined(separator: "\n"))) }
        flushTable(); flushQuote(); flushProse()
        return blocks
    }

    private static func isTableDivider(_ line: String) -> Bool {
        let inner = line.trimmingCharacters(in: CharacterSet(charactersIn: "| "))
        return !inner.isEmpty && inner.allSatisfy { "-:| ".contains($0) }
    }
    private static func cells(_ line: String) -> [String] {
        var inner = line.trimmingCharacters(in: .whitespaces)
        if inner.hasPrefix("|") { inner.removeFirst() }
        if inner.hasSuffix("|") { inner.removeLast() }
        return inner.components(separatedBy: "|").map { $0.trimmingCharacters(in: .whitespaces) }
    }

    // MARK: Prose

    /// Paragraphs (lines joined as Markdown joins them, blank lines between
    /// paragraphs) and list items with hanging indents.
    static func prose(_ text: String, size: CGFloat = bodySize, color: NSColor = Palette.text) -> NSAttributedString {
        let result = NSMutableAttributedString()
        let base: [NSAttributedString.Key: Any] = [.font: NSFont.systemFont(ofSize: size), .foregroundColor: color]
        var paragraph: [String] = []
        var listCounter: [Int: Int] = [:]
        func newline(_ spacing: CGFloat) {
            guard result.length > 0 else { return }
            let style = (result.attribute(.paragraphStyle, at: result.length - 1, effectiveRange: nil) as? NSParagraphStyle)?
                .mutableCopy() as? NSMutableParagraphStyle ?? NSMutableParagraphStyle()
            style.paragraphSpacing = spacing
            let range = (result.string as NSString).paragraphRange(for: NSRange(location: result.length - 1, length: 0))
            result.addAttribute(.paragraphStyle, value: style, range: range)
            result.append(NSAttributedString(string: "\n", attributes: base))
        }
        func flushParagraph() {
            guard !paragraph.isEmpty else { return }
            newline(10)
            let style = NSMutableParagraphStyle()
            style.lineHeightMultiple = 1.18
            let line = NSMutableAttributedString(attributedString: inline(paragraph.joined(separator: " "), base))
            line.addAttribute(.paragraphStyle, value: style, range: NSRange(location: 0, length: line.length))
            result.append(line)
            paragraph = []
        }
        for raw in text.components(separatedBy: "\n") {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty {
                flushParagraph()
                listCounter = [:]
                continue
            }
            let indent = raw.prefix { $0 == " " || $0 == "\t" }.reduce(0) { $0 + ($1 == "\t" ? 4 : 1) }
            let level = min(indent / 2, 4)
            var marker: String?
            var body = trimmed
            if let first = trimmed.first, "-*+".contains(first), trimmed.dropFirst().hasPrefix(" ") {
                marker = level % 2 == 0 ? "•" : "◦"
                body = String(trimmed.dropFirst(2))
            } else if let dot = trimmed.firstIndex(where: { $0 == "." || $0 == ")" }),
                      dot > trimmed.startIndex, trimmed[..<dot].allSatisfy(\.isNumber),
                      trimmed[trimmed.index(after: dot)...].hasPrefix(" ") {
                let number = listCounter[level, default: Int(trimmed[..<dot]) ?? 1]
                listCounter[level] = number + 1
                marker = "\(number)."
                body = String(trimmed[trimmed.index(dot, offsetBy: 2)...])
            }
            guard let mark = marker else {
                paragraph.append(trimmed)
                continue
            }
            flushParagraph()
            for deeper in listCounter.keys where deeper > level { listCounter[deeper] = nil }
            newline(result.length > 0 && level == 0 ? 5 : 3)
            let style = NSMutableParagraphStyle()
            style.lineHeightMultiple = 1.15
            let start = CGFloat(level) * 18 + 4
            style.firstLineHeadIndent = start
            style.headIndent = start + 18
            style.tabStops = [NSTextTab(textAlignment: .left, location: start + 18)]
            var markAttributes = base
            markAttributes[.foregroundColor] = Palette.secondary
            if mark.hasSuffix(".") { markAttributes[.font] = NSFont.monospacedDigitSystemFont(ofSize: size, weight: .regular) }
            let item = NSMutableAttributedString(string: mark + "\t", attributes: markAttributes)
            item.append(inline(body, base))
            item.addAttribute(.paragraphStyle, value: style, range: NSRange(location: 0, length: item.length))
            result.append(item)
        }
        flushParagraph()
        return result
    }

    /// Inline Markdown: bold, italic, strikethrough, code chips and links.
    static func inline(_ line: String, _ attributes: [NSAttributedString.Key: Any]) -> NSAttributedString {
        guard #available(macOS 12, *),
              let parsed = try? AttributedString(markdown: line, options: .init(interpretedSyntax: .inlineOnlyPreservingWhitespace))
        else { return NSAttributedString(string: line, attributes: attributes) }
        let output = NSMutableAttributedString(string: String(parsed.characters), attributes: attributes)
        let font = attributes[.font] as? NSFont ?? .systemFont(ofSize: bodySize)
        for run in parsed.runs {
            let range = NSRange(run.range, in: parsed)
            if let intent = run.inlinePresentationIntent {
                if intent.contains(.code) {
                    output.addAttributes([.font: NSFont.monospacedSystemFont(ofSize: font.pointSize * 0.88, weight: .regular),
                                          .backgroundColor: Palette.codeChip,
                                          .foregroundColor: Palette.text], range: range)
                }
                var traits: NSFontDescriptor.SymbolicTraits = []
                if intent.contains(.stronglyEmphasized) { traits.insert(.bold) }
                if intent.contains(.emphasized) { traits.insert(.italic) }
                if !traits.isEmpty, !intent.contains(.code) {
                    let descriptor = font.fontDescriptor.withSymbolicTraits(traits)
                    var styled = NSFont(descriptor: descriptor, size: font.pointSize) ?? font
                    if intent.contains(.stronglyEmphasized) {
                        styled = NSFontManager.shared.convert(styled, toHaveTrait: .boldFontMask)
                    }
                    output.addAttribute(.font, value: styled, range: range)
                }
                if intent.contains(.strikethrough) {
                    output.addAttribute(.strikethroughStyle, value: NSUnderlineStyle.single.rawValue, range: range)
                }
            }
            if let link = run.link {
                output.addAttributes([.link: link, .foregroundColor: Palette.link], range: range)
            }
        }
        return output
    }

    // MARK: Views

    static func label(_ text: NSAttributedString) -> NSTextField {
        let label = NSTextField(labelWithAttributedString: text)
        label.isSelectable = true
        label.allowsEditingTextAttributes = true // keeps link styling
        label.lineBreakMode = .byWordWrapping
        label.maximumNumberOfLines = 0
        label.cell?.wraps = true
        label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return label
    }

    static func view(for block: Block) -> NSView {
        switch block {
        case .text(let body): return label(prose(body))
        case .heading(let level, let title): return HeadingView(level: level, title: title)
        case .code(let language, let body): return CodeBlockView(language: language, code: body)
        case .quote(let body): return QuoteView(text: body)
        case .table(let rows): return TableBlockView(rows: rows)
        case .rule:
            let rule = NSBox()
            rule.boxType = .separator
            return rule
        }
    }

    /// Update a view in place for a block of the same kind that grew while
    /// streaming. False when it has to be rebuilt.
    static func update(_ view: NSView, from old: Block, to new: Block) -> Bool {
        switch (old, new, view) {
        case (.text, .text(let body), let label as NSTextField):
            label.attributedStringValue = prose(body)
            return true
        case (.code(let a, _), .code(let b, let body), let code as CodeBlockView) where a == b:
            code.update(code: body)
            return true
        default:
            return false
        }
    }
}

extension Palette {
    /// Inline code's chip and code blocks' header.
    static let codeChip = dynamic(0xEDEBE3, 0x3A3A37)
    /// The chats column, a shade off the chat.
    static let sidebar = dynamic(0xF2F0E9, 0x2B2B29)
    static let codePanel = dynamic(0xF5F4EF, 0x1F1F1D)
    static let link = dynamic(0x2C65CF, 0x6AA0F8)
}

/// A heading; the first two levels get a rule under them (Enchanted's theme).
final class HeadingView: NSStackView {
    init(level: Int, title: String) {
        super.init(frame: .zero)
        orientation = .vertical
        alignment = .leading
        spacing = 5
        let size: CGFloat = [20, 17, 15.5, 14.5, 14, 14][min(level, 6) - 1]
        let text = Markdown.label(Markdown.inline(title, [.font: NSFont.systemFont(ofSize: size, weight: .semibold),
                                                          .foregroundColor: Palette.text]))
        addArrangedSubview(text)
        text.widthAnchor.constraint(equalTo: widthAnchor).isActive = true
        if level <= 2 {
            let rule = NSBox()
            rule.boxType = .separator
            addArrangedSubview(rule)
            rule.widthAnchor.constraint(equalTo: widthAnchor).isActive = true
        }
        edgeInsets = NSEdgeInsets(top: level <= 2 ? 8 : 4, left: 0, bottom: 0, right: 0)
    }
    required init?(coder: NSCoder) { fatalError("not used") }
}

/// A block quote: a bar and the text in the secondary colour.
final class QuoteView: NSView {
    init(text: String) {
        super.init(frame: .zero)
        let bar = RoundedBox(radius: 1.5, fill: Palette.border, border: nil)
        bar.translatesAutoresizingMaskIntoConstraints = false
        let body = Markdown.label(Markdown.prose(text, color: Palette.secondary))
        body.translatesAutoresizingMaskIntoConstraints = false
        addSubview(bar)
        addSubview(body)
        NSLayoutConstraint.activate([
            bar.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 2),
            bar.widthAnchor.constraint(equalToConstant: 3),
            bar.topAnchor.constraint(equalTo: topAnchor),
            bar.bottomAnchor.constraint(equalTo: bottomAnchor),
            body.leadingAnchor.constraint(equalTo: bar.trailingAnchor, constant: 10),
            body.trailingAnchor.constraint(equalTo: trailingAnchor),
            body.topAnchor.constraint(equalTo: topAnchor, constant: 2),
            body.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -2),
        ])
    }
    required init?(coder: NSCoder) { fatalError("not used") }
}

/// A Markdown table: header row in semibold on a tint, hairline borders.
final class TableBlockView: RoundedBox {
    init(rows: [[String]]) {
        super.init(radius: 8, fill: Palette.surface, border: Palette.border)
        let columns = rows.map(\.count).max() ?? 0
        let grid = NSGridView(numberOfColumns: columns, rows: 0)
        grid.rowSpacing = 0
        grid.columnSpacing = 0
        grid.translatesAutoresizingMaskIntoConstraints = false
        for (index, row) in rows.enumerated() {
            let cells: [NSView] = (0..<columns).map { column in
                let text = column < row.count ? row[column] : ""
                let label = Markdown.label(Markdown.inline(text, [
                    .font: NSFont.systemFont(ofSize: 13, weight: index == 0 ? .semibold : .regular),
                    .foregroundColor: Palette.text]))
                let cell = RoundedBox(radius: 0, fill: index == 0 ? Palette.codeChip : nil, border: nil)
                label.translatesAutoresizingMaskIntoConstraints = false
                // Cells keep their words whole before prose wraps, but stay
                // below the window's own size (500) so a wide table never
                // resizes the panel.
                label.setContentCompressionResistancePriority(NSLayoutConstraint.Priority(490), for: .horizontal)
                // Columns hug their content; the last one takes the spare width.
                if column < columns - 1 { label.setContentHuggingPriority(NSLayoutConstraint.Priority(260), for: .horizontal) }
                cell.addSubview(label)
                NSLayoutConstraint.activate([
                    label.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 10),
                    label.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -10),
                    label.topAnchor.constraint(equalTo: cell.topAnchor, constant: 6),
                    label.bottomAnchor.constraint(equalTo: cell.bottomAnchor, constant: -6),
                ])
                return cell
            }
            grid.addRow(with: cells)
        }
        for row in 0..<grid.numberOfRows {
            for column in 0..<grid.numberOfColumns { grid.cell(atColumnIndex: column, rowIndex: row).yPlacement = .fill }
        }
        for column in 0..<grid.numberOfColumns { grid.column(at: column).xPlacement = .fill }
        addSubview(grid)
        NSLayoutConstraint.activate([
            grid.leadingAnchor.constraint(equalTo: leadingAnchor),
            grid.trailingAnchor.constraint(equalTo: trailingAnchor),
            grid.topAnchor.constraint(equalTo: topAnchor),
            grid.bottomAnchor.constraint(equalTo: bottomAnchor),
        ])
        layer?.masksToBounds = true
    }
    required init?(coder: NSCoder) { fatalError("not used") }
}

/// A fenced code block, after Enchanted's: a header with the language and
/// Copy, then the code in colour; long lines scroll sideways, not wrap.
final class CodeBlockView: RoundedBox {
    private var code: String
    private let language: String
    private let body = NSTextField(labelWithString: "")
    private let scroll = NSScrollView()
    private var bodyHeight: NSLayoutConstraint!
    private let copy = NSButton()

    init(language: String, code: String) {
        self.code = code
        self.language = language
        super.init(radius: 8, fill: Palette.codePanel, border: Palette.border)
        layer?.masksToBounds = true
        let header = RoundedBox(radius: 0, fill: Palette.codeChip, border: nil)
        header.translatesAutoresizingMaskIntoConstraints = false
        let name = NSTextField(labelWithString: language.isEmpty ? "code" : language)
        name.font = .monospacedSystemFont(ofSize: 11.5, weight: .semibold)
        name.textColor = Palette.secondary
        name.lineBreakMode = .byTruncatingTail
        name.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        copy.image = NSImage(systemSymbolName: "doc.on.doc", accessibilityDescription: "Copy")
        copy.title = " Copy"
        copy.imagePosition = .imageLeading
        copy.isBordered = false
        copy.font = .systemFont(ofSize: 11)
        copy.contentTintColor = Palette.secondary
        copy.target = self
        copy.action = #selector(copyCode)
        let bar = NSStackView(views: [name, NSView(), copy])
        bar.orientation = .horizontal
        bar.translatesAutoresizingMaskIntoConstraints = false
        header.addSubview(bar)

        body.isSelectable = true
        body.lineBreakMode = .byClipping
        body.maximumNumberOfLines = 0
        body.cell?.wraps = false
        body.cell?.isScrollable = false
        body.translatesAutoresizingMaskIntoConstraints = false
        let document = FlippedView()
        document.translatesAutoresizingMaskIntoConstraints = false
        document.addSubview(body)
        scroll.documentView = document
        scroll.hasHorizontalScroller = true
        scroll.hasVerticalScroller = false
        scroll.autohidesScrollers = true
        scroll.scrollerStyle = .overlay
        scroll.drawsBackground = false
        scroll.verticalScrollElasticity = .none
        scroll.translatesAutoresizingMaskIntoConstraints = false
        addSubview(header)
        addSubview(scroll)
        bodyHeight = scroll.heightAnchor.constraint(equalToConstant: 20)
        NSLayoutConstraint.activate([
            header.leadingAnchor.constraint(equalTo: leadingAnchor),
            header.trailingAnchor.constraint(equalTo: trailingAnchor),
            header.topAnchor.constraint(equalTo: topAnchor),
            bar.leadingAnchor.constraint(equalTo: header.leadingAnchor, constant: 12),
            bar.trailingAnchor.constraint(equalTo: header.trailingAnchor, constant: -8),
            bar.topAnchor.constraint(equalTo: header.topAnchor, constant: 5),
            bar.bottomAnchor.constraint(equalTo: header.bottomAnchor, constant: -5),
            scroll.leadingAnchor.constraint(equalTo: leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: trailingAnchor),
            scroll.topAnchor.constraint(equalTo: header.bottomAnchor),
            scroll.bottomAnchor.constraint(equalTo: bottomAnchor),
            bodyHeight,
            body.leadingAnchor.constraint(equalTo: document.leadingAnchor, constant: 14),
            body.topAnchor.constraint(equalTo: document.topAnchor, constant: 12),
            document.trailingAnchor.constraint(greaterThanOrEqualTo: body.trailingAnchor, constant: 14),
            document.widthAnchor.constraint(greaterThanOrEqualTo: scroll.contentView.widthAnchor),
            document.heightAnchor.constraint(equalTo: scroll.contentView.heightAnchor),
        ])
        update(code: code)
    }
    required init?(coder: NSCoder) { fatalError("not used") }

    /// New text for the block (streaming), recoloured in place.
    func update(code: String) {
        self.code = code
        body.attributedStringValue = CodeHighlighter.highlight(code, language: language)
        bodyHeight.constant = ceil(body.fittingSize.height) + 24
    }
    var plainText: String { code }

    @objc private func copyCode() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(code, forType: .string)
        copy.title = " Copied"
        copy.image = NSImage(systemSymbolName: "checkmark", accessibilityDescription: "Copied")
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            self?.copy.title = " Copy"
            self?.copy.image = NSImage(systemSymbolName: "doc.on.doc", accessibilityDescription: "Copy")
        }
    }
}

/// Light syntax colours for the languages that come up: VEX and the C family,
/// Python, shell, JSON. One left-to-right pass, so a quote or comment marker
/// inside a string stays part of the string.
enum CodeHighlighter {
    static let keyword = Palette.dynamic(0x9B2393, 0xFC5FA3)
    static let string = Palette.dynamic(0xC41A16, 0xFC6A5D)
    static let comment = Palette.dynamic(0x5D6C79, 0x7F8C98)
    static let number = Palette.dynamic(0x1C00CF, 0xD0BF69)
    static let attribute = Palette.dynamic(0x0F68A0, 0x41A1C0)

    private struct Grammar {
        let pattern: NSRegularExpression
        let keywords: Set<String>
    }

    private static func grammar(_ comments: String, _ keywords: String, attributes: Bool = false) -> Grammar {
        let attribute = attributes ? #"|(?<attribute>(?:\b[fiuvpsd234])?@[A-Za-z_]\w*|\$[A-Za-z_]\w*)"# : ""
        let pattern = "(?<comment>\(comments))|(?<string>\"(?:\\\\.|[^\"\\\\\\n])*\"|'(?:\\\\.|[^'\\\\\\n])*')"
            + attribute + #"|(?<number>\b\d+(?:\.\d+)?(?:[eE][-+]?\d+)?\b)|(?<word>\b[A-Za-z_]\w*\b)"#
        return Grammar(pattern: try! NSRegularExpression(pattern: pattern, options: [.anchorsMatchLines]),
                       keywords: Set(keywords.split(separator: " ").map(String.init)))
    }

    private static let cFamily = grammar(#"//[^\n]*|/\*[\s\S]*?\*/"#,
        "if else for foreach while do return break continue int float vector vector2 vector4 matrix matrix3 string dict void "
        + "const export function struct true false null nil let var func class import static public private new in "
        + "auto bool char double long unsigned switch case default", attributes: true)
    private static let python = grammar("#[^\\n]*",
        "def class return if elif else for while in not and or is None True False import from as with try except "
        + "finally raise lambda yield pass break continue global nonlocal async await self print len range")
    private static let shell = grammar("#[^\\n]*",
        "if then else elif fi for in do done while case esac function return export local echo cd set unset source "
        + "exit sudo", attributes: true)
    private static let json = grammar("(?!x)x", "true false null")

    private static func grammar(for language: String) -> Grammar? {
        switch language.lowercased() {
        case "vex", "vfl", "c", "cpp", "c++", "h", "glsl", "hlsl", "opencl", "cl", "js", "javascript", "ts", "typescript",
             "swift", "java", "rust", "rs", "go", "kotlin", "cs", "csharp": return cFamily
        case "python", "py", "hython", "python3": return python
        case "sh", "bash", "zsh", "shell", "console", "tcsh", "csh": return shell
        case "json", "jsonl": return json
        default: return nil
        }
    }

    static func highlight(_ code: String, language: String) -> NSAttributedString {
        let font = NSFont.monospacedSystemFont(ofSize: 12.5, weight: .regular)
        let style = NSMutableParagraphStyle()
        style.lineHeightMultiple = 1.2
        let output = NSMutableAttributedString(string: code, attributes: [
            .font: font, .foregroundColor: Palette.text, .paragraphStyle: style])
        guard let grammar = grammar(for: language) else { return output }
        let whole = NSRange(location: 0, length: (code as NSString).length)
        for match in grammar.pattern.matches(in: code, range: whole) {
            var color: NSColor?
            if match.range(withName: "comment").location != NSNotFound { color = comment }
            else if match.range(withName: "string").location != NSNotFound { color = string }
            else if grammar.pattern.pattern.contains("?<attribute>"), match.range(withName: "attribute").location != NSNotFound { color = attribute }
            else if match.range(withName: "number").location != NSNotFound { color = number }
            else if match.range(withName: "word").location != NSNotFound,
                    grammar.keywords.contains((code as NSString).substring(with: match.range)) { color = keyword }
            if let color = color { output.addAttribute(.foregroundColor, value: color, range: match.range) }
        }
        return output
    }
}
