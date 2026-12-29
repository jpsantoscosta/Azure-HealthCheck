# Writing style for client-facing text

These rules apply to every piece of text a client or consultant reads. Today
that is the check catalog entries (criterion, justification, recommendation)
and the README, and the text of a report made with the report builder. `validate`
warns about some of these rules. They come on top of British English and
ASCII only. Fixed values (ids, titles, section and subsection
names) stay verbatim even where a rule below would word them differently.

## Process

1. Write the text.
2. Scan it against every rule below.
3. Rewrite what breaks a rule, keeping the meaning. Cut rather than reword
   when the words carry no fact.
4. Test each sentence: could it appear unchanged in another vendor's report
   about a different check? If yes, it says nothing specific. Replace it with
   the mechanism, the setting, the number or the consequence, or cut it.

## Words and phrases

- Avoid these words: additionally, crucial, delve, enhance, foster, landscape,
  pivotal, showcase, testament, underscore, vibrant, robust, seamless,
  comprehensive, holistic, streamline, empower, ensure (prefer "make sure" or
  say what happens).
- Plain verbs: "use", not "utilise" or "leverage". "Is" or "has", not
  "serves as", "stands as", "boasts" or "features".
- No filler: "in order to" becomes "to"; delete "it is important to note
  that", "it should be noted", "in today's cloud environment".
- No trailing "-ing" clause that adds no fact ("..., ensuring compliance",
  "..., highlighting the risk").
- No vague attribution ("experts recommend", "industry best practice"). Name
  the source (Microsoft, NCSC, the benchmark control) or delete the claim.
- No abstract metaphor nouns (vector, surface, posture, landscape, journey,
  north star). Use the concrete word: "anyone on the internet can try to log
  in", not "increases the attack surface".
- Cut adverbs and intensifiers (significantly, highly, truly, critically).
  Give the number or use a stronger verb.
- One name per thing. If it is a "management lock", call it that every time;
  do not cycle to "resource lock", "lock policy", "protection".
- No "from X to Y" unless X and Y sit on a real scale.

## Sentence patterns

- One idea per sentence. Split any sentence a reader would need to read twice.
- Active voice with the actor named, unless the actor is unknown or does not
  matter: "Azure deletes the disk", "an administrator can restore the vault".
- At most one hedge per sentence, and only "may" or "can".
- No "not just X, but Y" and no "it is not X, it is Y". State the point.
- Do not force lists or clauses into groups of three.
- No metaphor, aphorism or figurative verb where a literal phrase exists.
- Whole sentences with articles and verbs. Spell out abbreviations on first
  use unless the reader is an Azure administrator who uses them daily (VM,
  NSG, RDP, SSH, TLS are fine).

## Punctuation and formatting

- No em dashes, no en dashes, and no hyphen used as a dash. Use a full stop or
  a comma. Avoid parentheses as a substitute for a dash.
- A colon only introduces a list or an example.
- No bold labels that restate their line. No decorative emoji. Straight
  quotes only.
- Sentence-case headings, except the fixed section names.

## Tone

- Say what the setting does and what happens if it is wrong, not how it feels.
  Name the mechanism or the number.
- No generic conclusions ("this improves your overall security"). State the
  specific outcome: "a deleted blob can be recovered for the retention period".
- No praise, no reassurance, no marketing, no chatbot phrases.

## What good catalog text looks like

Criterion, one sentence, what was verified:
  "Checks whether each storage account sets a minimum TLS version of 1.2."

Justification, one or two sentences, the concrete consequence:
  "A storage account that accepts TLS 1.0 or 1.1 lets clients connect with
  protocol versions that have known weaknesses and that Microsoft is retiring
  for Azure Storage."

Recommendation, one to three sentences, the action and where to take it:
  "Set the minimum TLS version to 1.2 on each listed account, after checking
  that no client still connects with an older version. Azure Policy can deny
  new accounts that allow older versions."

Slop version of the same justification, for contrast:
  "Enforcing modern TLS is crucial for a robust security posture, ensuring
  data in transit is protected against evolving threats."
