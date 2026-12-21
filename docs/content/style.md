+++
title = "Style guide"
weight = 90

[extra]
group = "About these docs"
+++

## On this page

- The structure every page follows.
- How to word things.
- How to lay out text, procedures and call-out boxes.
- How to draw diagrams.
- Which examples to use.

## Before you read

Nothing.

## Summary

Every page in these docs follows the same structure, in the same order, so a reader always knows
where to find the summary, the details and the questions. Wording is literal, with one term for
one thing and exact values. Every diagram also appears as a text list. Examples are fictional,
because the site is public.

## Page structure

Every content page has these six sections, in this order:

1. **On this page:** 3 to 5 bullets naming what the page covers.
2. **Before you read:** links to the pages it assumes, or "Nothing".
3. **Summary:** at most 5 sentences. The outcome comes first.
4. **The body:** the details, under headings.
5. **Check your understanding:** questions, with each answer in a collapsed box that links to
   its proof.
6. **Related pages.**

## Wording

- Use literal language. Do not use idioms, metaphors, jokes or rhetorical questions.
- Use one term for one thing, as the [glossary](@/glossary.md) defines it. Do not switch between
  synonyms for variety. Link a glossary term the first time it appears on a page.
- Do not use "just", "simply", "obviously" or "easy".
- Say what happens first, then why.
- Use exact values: "90 days", not "a while"; `review_due`, not "a flag".
- When something is not verified, write **Not verified**, and say what would verify it.

## Layout

- A paragraph has at most 4 sentences.
- Use a list for 3 or more items.
- Use a table when several things are compared on the same attributes.
- Write a procedure as numbered steps, with the expected result after each step.
- Use call-out boxes only with these fixed meanings:

| Box | Meaning |
|---|---|
| **Note** | Extra detail that the rest of the page does not depend on. |
| **Warning** | Something that can lose data or expose information. |
| **Answer** (collapsed) | The answer to a "Check your understanding" question. |

- Use the theme's default colours. Do not add animations or pop-ups.

## Diagrams

Diagrams are written in [Mermaid](https://mermaid.js.org/) inside the Markdown, so they change
with the text in the same pull request.

- Give each diagram a title, and one sentence saying what it shows.
- Follow each diagram with the same information as a text list.
- Use at most about 12 boxes. Split a larger diagram into two.
- Use the same shape for the same kind of thing on every page. The
  [diagram legend](@/legend.md) lists the shapes.

## Examples

- Use fictional examples only: the repository `owner/site`, and the people `alice`, `bob` and
  `carol`. These are the names the tests use.
- Do not use a real private repository, or a real person's login.

> **Warning:** The site is public. A real repository name or login in an example publishes it.

## How this site is built

The site is built with [Zola](https://www.getzola.org/), a single program with no packages to
install. Its files are in `docs/`: `config.toml` for the settings, `content/` for the pages,
`templates/` for the page layout, and `static/` for the stylesheet and scripts. The `Docs`
workflow builds it on every pull request, and publishes it to GitHub Pages from `main`. A link
to a missing page or a missing heading fails the build.

Before it builds, the workflow runs two checks in `docs/check/`:

- `check_docs.py` fails if the triggers, built-in assumptions or inputs on these pages differ from
  the code, if a page names a test that does not exist, or if a generated example differs from
  what the code produces. After a deliberate change, `python docs/check/check_docs.py --write`
  rewrites the generated examples.
- `mermaid.mjs` fails if a diagram does not parse with the copy of Mermaid the site serves.

[How it is tested](@/testing.md#what-the-docs-checks-catch) lists what each check catches.

To preview it locally:

1. Download Zola 0.23.6 for your system from its
   [releases page](https://github.com/getzola/zola/releases/tag/v0.23.6). Expected result: one
   program, `zola` (or `zola.exe` on Windows).
2. From the top folder of the repository, run `zola --root docs serve`. Expected result: it
   prints a local address, such as `http://127.0.0.1:1111`.
3. Open that address. Expected result: the site, which reloads when a page is saved.

**Why Zola.** It is one program, so the build installs one file and checks it against the
checksum Zola publishes. There are no packages whose versions can change between builds.

**Why diagrams come from this site.** Mermaid draws the diagrams. A copy of it, version 12.4.1,
is in `static/javascripts/`, with its licence. Pages load that copy, and no script from another
site. A diagram therefore looks the same until someone changes the copy in a pull request.

## Check your understanding

1. Where on a page is its summary, and how long can it be?

    <details><summary>Answer</summary>

    Third, after "On this page" and "Before you read". It has at most 5 sentences. See
    [Page structure](#page-structure).

    </details>

2. A page calls the same thing a "decision" in one paragraph and an "exception" in the next.
   What is wrong, and what decides which word is right?

    <details><summary>Answer</summary>

    One thing must have one term. The [glossary](@/glossary.md) decides which word is right.
    See [Wording](#wording).

    </details>

3. A pull request adds a link to a page that does not exist. What happens?

    <details><summary>Answer</summary>

    The `Docs` workflow fails, because Zola checks every link to a page or heading. See
    [How this site is built](#how-this-site-is-built).

    </details>

4. Why do examples use `owner/site` rather than a real repository?

    <details><summary>Answer</summary>

    The site is public, so a real name in an example would publish it. See
    [Examples](#examples).

    </details>

## Related pages

- [Diagram legend](@/legend.md)
- [Glossary](@/glossary.md)
