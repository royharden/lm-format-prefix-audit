# Fixed-label prefix audit

Inspect which characters can come next in a partial label. This offline
exercise uses the character parser in [lm-format-enforcer][upstream] to
recognize two synthetic labels, `accept` and `reject`.

~~~json
{"prefix":"","allowed_next":["a","r"],"can_end":false}
{"prefix":"a","allowed_next":["c"],"can_end":false}
{"prefix":"accept","allowed_next":[],"can_end":true}
~~~

`inspect_prefix` returns a dictionary and `render` returns compact JSON. Each
call starts from a fresh parser state and checks membership before consuming a
character. Empty prefixes are valid. Invalid input types, inputs longer than
16 code points, and invalid prefixes return a single error code without
partial parser state.

## Run the guarded checks

Use Linux or Ubuntu on WSL, Python 3.10, Git, and `libseccomp.so.2`. While
online, prepare a separate upstream checkout and install it into a dedicated
virtual environment. Run these commands from the exercise checkout.

~~~sh
reference="$(pwd)/../lm-format-enforcer-v0.11.2"
git clone https://github.com/noamgat/lm-format-enforcer.git "$reference"
git -C "$reference" checkout --detach 21b3619b8ef492bab5292cb164ccef78230e8041
python3.10 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt "$reference"
~~~

Run the checks offline after provisioning.

~~~sh
.venv/bin/python -I -B gate.py --upstream "$reference"
~~~

The gate clears inherited environment variables, disables telemetry, and checks
that the kernel denies outbound connects and listener binds in both the parent
and an exec'd child. Before importing the dependency, the checker confirms its
local install origin and compares its Python source against the pinned Git
blobs. Six tests cover the prefix contract. Two in-memory mutation controls
verify that the tests catch failures to keep returned state and guard parser
membership. The exercise uses no model, tokenizer, live inference, or real data.

The original study depends on Noam Gat's lm-format-enforcer 0.11.2
at [the pinned commit][pin]. Its [MIT license][license] and third-party
notices remain with the upstream source and installed distribution.

[upstream]: https://github.com/noamgat/lm-format-enforcer/tree/21b3619b8ef492bab5292cb164ccef78230e8041
[pin]: https://github.com/noamgat/lm-format-enforcer/commit/21b3619b8ef492bab5292cb164ccef78230e8041
[license]: https://github.com/noamgat/lm-format-enforcer/blob/21b3619b8ef492bab5292cb164ccef78230e8041/LICENSE
