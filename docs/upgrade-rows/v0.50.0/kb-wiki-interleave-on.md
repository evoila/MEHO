## Note
The switch `KB_WIKI_INTERLEAVE` (Helm: `config.kbWikiInterleave`) is on by default from release 0.50. After the upgrade, the order of the hits in a `search_knowledge` answer changes when the tenant's wiki has hits: store hits and wiki hits come in turns (store hit 1, wiki hit 1, store hit 2, ...), not all store hits first. When the answer is too large, the last places of both lists are left out. The tool text of `search_knowledge` says so. The REST answer does not change. An install without a wiki sees no change in the order.

## Action
An agent or a script that reads the first hit as the best hit of the whole list must read the best hit of each source. To turn it off, set the Helm value `config.kbWikiInterleave: "false"`.
