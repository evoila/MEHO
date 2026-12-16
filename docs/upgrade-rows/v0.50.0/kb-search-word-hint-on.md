## Note
The switch `KB_SEARCH_WORD_HINT` (Helm: `config.kbSearchWordHint`) is on by default from release 0.50. After the upgrade, the shape of a `search_knowledge` answer changes: it has the new field `word_match`, `some` when at least one stored hit matched words of the question and `none` when no hit did. The text of the `query` input tells the agent to search with a few key words, and to search again with other words when `word_match` is `none`.

## Action
None; a client that refuses fields it does not know must accept `word_match`. To turn it off, set the Helm value `config.kbSearchWordHint: "false"`.
