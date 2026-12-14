## Note
The switch `KB_SEARCH_PLAIN_SENTENCES` is on by default from release 0.50. After the upgrade, a knowledge search with a question that no passage holds word for word gets a second word search: a passage then needs only one of the first 32 different words of the question. So a long question, for example a pasted ticket sentence, can get hits and word scores where it had none, and the order of the hits of `search_knowledge` and of a knowledge search on REST can change. A question that some passage holds word for word is answered as before. Memory search and operation search do not change.

## Action
None. To turn it off, set the switch with Helm: `extraEnv: [{name: KB_SEARCH_PLAIN_SENTENCES, value: "false"}]`.
