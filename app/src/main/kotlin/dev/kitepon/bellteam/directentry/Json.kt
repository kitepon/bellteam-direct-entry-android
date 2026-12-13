package dev.kitepon.bellteam.directentry

/** The F26 wire uses only strings, arrays and objects of strings, and its transcripts are signed over JSON.stringify bytes, so this encoder reproduces those bytes (org.json would escape "/"). */
object Json {
    fun encode(value: Any?): String = StringBuilder().also { write(it, value) }.toString()

    private fun write(out: StringBuilder, value: Any?) {
        when (value) {
            null -> out.append("null")
            is String -> {
                out.append('"')
                for (c in value) when {
                    c == '"' -> out.append("\\\"")
                    c == '\\' -> out.append("\\\\")
                    c == '\n' -> out.append("\\n")
                    c == '\r' -> out.append("\\r")
                    c == '\t' -> out.append("\\t")
                    c == '\b' -> out.append("\\b")
                    c == '\u000c' -> out.append("\\f")
                    c < ' ' -> out.append("\\u%04x".format(c.code))
                    else -> out.append(c)
                }
                out.append('"')
            }
            is List<*> -> { out.append('['); value.forEachIndexed { i, v -> if (i > 0) out.append(','); write(out, v) }; out.append(']') }
            is Map<*, *> -> { out.append('{'); var first = true
                for ((k, v) in value) { if (!first) out.append(','); first = false; write(out, k as String); out.append(':'); write(out, v) }
                out.append('}') }
            else -> throw IllegalArgumentException("unsupported JSON value")
        }
    }

    /** One flat object whose values are all strings (every F26 server record is one); anything else throws. */
    fun parseFlat(bytes: ByteArray): Map<String, String> {
        val s = String(bytes, Charsets.UTF_8); var i = 0
        fun ws() { while (i < s.length && s[i].isWhitespace()) i++ }
        fun expect(c: Char) { ws(); require(i < s.length && s[i] == c) { "expected $c" }; i++ }
        fun string(): String {
            expect('"'); val sb = StringBuilder()
            while (true) {
                require(i < s.length) { "unterminated string" }
                val c = s[i++]
                if (c == '"') return sb.toString()
                if (c != '\\') { sb.append(c); continue }
                require(i < s.length) { "bad escape" }
                when (val e = s[i++]) {
                    '"', '\\', '/' -> sb.append(e)
                    'n' -> sb.append('\n'); 'r' -> sb.append('\r'); 't' -> sb.append('\t'); 'b' -> sb.append('\b'); 'f' -> sb.append('\u000c')
                    'u' -> { require(i + 4 <= s.length) { "bad escape" }; sb.append(s.substring(i, i + 4).toInt(16).toChar()); i += 4 }
                    else -> throw IllegalArgumentException("bad escape")
                }
            }
        }
        val result = LinkedHashMap<String, String>()
        expect('{'); ws()
        if (i < s.length && s[i] == '}') { i++ } else while (true) {
            val key = string(); expect(':'); ws(); result[key] = string(); ws()
            require(i < s.length) { "unterminated object" }
            if (s[i] == ',') { i++; continue }
            expect('}'); break
        }
        ws(); require(i == s.length) { "trailing data" }
        return result
    }
}
