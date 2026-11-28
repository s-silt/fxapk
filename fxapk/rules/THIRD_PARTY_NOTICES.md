# Third-party notices — fxapk/rules

fxapk itself is MIT-licensed (see the root `LICENSE`). The data listed below is
third-party material under its own license; it is distributed alongside fxapk
and is **not** relicensed under MIT.

## Public Suffix List (MPL-2.0)

- File: `public_suffix_list.dat`
- Upstream: Public Suffix List
- Original source (pinned):
  https://github.com/publicsuffix/list/blob/73edc270543c9a079e6a21f310adc5744ee7c20d/public_suffix_list.dat
- SHA-256: `1031f51ef0e253ed7fb74c5864232068a27c7456b52890df0a8c1ba837a812e4`
- License: Mozilla Public License, Version 2.0. Full text: `MPL-2.0.txt`.
- Use: fxapk consumes the `===BEGIN PRIVATE DOMAINS===` section for offline
  provider-suffix labelling. The complete pinned list is retained verbatim and
  unmodified, including its MPL-2.0 header, so the Source Code Form of this
  Covered Software is available in every distribution.
- This file is a separate MPL-2.0 file. It is not merged into, and its contents
  are not copied into, any MIT-licensed fxapk rule file.

## cdncheck (MIT)

- Upstream: projectdiscovery/cdncheck v1.3.3
- Original source (pinned):
  https://github.com/projectdiscovery/cdncheck/blob/f070c9bf504f3d31772050d22f4fbf02b095cabe/cmd/generate-index/provider.yaml
- License: MIT. Full notice: `cdncheck-MIT.txt`, reproduced below.
- Use: fxapk copies no entries from the pinned `provider.yaml`. Its
  `common.fqdn` section independently corroborates the locally maintained,
  canonical Aliyun and Tencent CDN facts in `providers.yaml`
  (`providers.yaml#cdn.aliyun`, `providers.yaml#cdn.tencent`), which
  `cdn_provider_snapshot.yaml` references by id. No generated feeds (IP/CIDR
  indexes or other generated outputs of cdncheck) are included.

```
MIT License

Copyright (c) 2021 ProjectDiscovery, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
