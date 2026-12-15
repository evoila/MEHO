## Note
The switch `KB_WIKI_FILTERED_SEARCH` (Helm: `config.kbWikiFilteredSearch`) is on by default from release 0.50. After the upgrade, a `search_knowledge` call (and `POST /api/v1/retrieve`) whose only filters are `product` and/or `version` also searches the tenant's wiki, when the wiki's collection applies these filters. So such an answer can hold wiki hits where it had none, and a filtered search sends more queries to the docs service: one search more, and `read_docs` can read a hit a second time with the caller's exact filter values. An install without the docs add-on or without a wiki sees no change.

## Action
None. To turn it off, set the Helm value `config.kbWikiFilteredSearch: "false"`. Every filter then skips the wiki.
