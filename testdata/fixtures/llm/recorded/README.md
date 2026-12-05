# Recorded model responses

`scripts/record_llm_responses.py` writes the raw chat completion bodies of a real
model here, one file per request. `tests/test_llm.py` replays every file in this
folder against the same fixture session and checks that no saved claim cites an
address or line that the request did not contain.
