package dev.kitepon.bellteam.directentry

/** What the reader needs from one autofill view node; the service adapts AssistStructure.ViewNode to this so the rules are testable without Android. */
class PageNode(
    val id: Any?, val scheme: String?, val domain: String?, val hints: List<String>, val htmlType: String?,
    val inputType: Int, val isText: Boolean, val children: List<PageNode> = emptyList(),
)

/** services go to the proof; passwordId is the registered field role, userId the nearest preceding sign-in name field (may be null). */
class Page(val services: List<EntryService>, val userId: Any?, val passwordId: Any)

object PageReader {
    private const val CLASS_MASK = 0xf; private const val VARIATION_MASK = 0xff0
    private const val CLASS_TEXT = 1; private const val CLASS_NUMBER = 2
    private val TEXT_PASSWORDS = setOf(0x80, 0x90, 0xe0); private const val NUMBER_PASSWORD = 0x10

    private fun isPassword(n: PageNode): Boolean {
        if ("password" in n.hints || n.htmlType == "password") return true
        val variation = n.inputType and VARIATION_MASK
        return when (n.inputType and CLASS_MASK) { CLASS_TEXT -> variation in TEXT_PASSWORDS; CLASS_NUMBER -> variation == NUMBER_PASSWORD; else -> false }
    }

    /** null when there is no password field: F26 would spend its one-use grant on a page that cannot take the credential. */
    fun read(roots: List<PageNode>): Page? {
        val services = ArrayList<EntryService>()
        var user: PageNode? = null; var password: PageNode? = null
        fun walk(n: PageNode) {
            val domain = n.domain
            if (!domain.isNullOrEmpty()) services.add(
                if (n.scheme.isNullOrEmpty()) EntryService(false, domain) else EntryService(true, n.scheme.lowercase() + "://" + domain))
            if (password == null && n.isText) {
                if (isPassword(n)) password = n
                else if ("username" in n.hints || "emailAddress" in n.hints || n.htmlType == "email" || n.htmlType == "text" || (n.inputType and CLASS_MASK) == CLASS_TEXT) user = n
            }
            n.children.forEach(::walk)
        }
        roots.forEach(::walk)
        val p = password ?: return null
        return Page(services.distinct(), user?.id, p.id!!) // a text node always carries an id
    }
}
