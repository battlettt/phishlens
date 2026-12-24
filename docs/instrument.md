# The lens

The instrument is a forensic bench. A letter lies on a green blotter. The visitor drags a brass magnifier over it. The page draws the same letter twice, at the same coordinates. Outside the glass you see the inbox view: display name, link text, ordinary type. Inside the glass you see the second rendering: the real From address, where each link really goes, look-alike letters as code points, and text the inbox hid.

The envelope beside the letter carries the Received hops as postmarks and three wax seals for SPF, DKIM, and DMARC. Each seal is intact, broken, or missing according to the engine.

## Material

Walnut bench, green blotter, cream laid paper, kraft envelope, brass rim, wax seals. The desk lamp is the theme in both light and dark. The letter uses a book face. The bench uses a workshop grotesque. Glass, paper fibre, and wax were checked against photographs of a brass magnifier on a page, laid paper, and a wax seal on a folded letter. The glass layer is drawn with CSS zoom so the laid lines stay sharp under the lens.

## What is live

Every verdict, seal, postmark, finding, and lens reveal comes from `extensions/shared/engine.js` running in the page. `demo/build.py` copies that file to `demo/engine.js` and checks the bytes match. Case letters live in `demo/cases.js`. The visitor can drop a `.eml` file or paste raw source. Analysis stays in the tab. The page Content-Security-Policy sets `connect-src 'none'`.

Nothing on the bench is a recorded verdict. The old static walkthrough remains at `demo/showcase.html`.

## Modes

- Case tray: ten letters, from obvious to hard, including legitimate mail that looks suspicious. The visitor stamps a verdict before the engine speaks.
- Your letter: drop or paste. Analysed locally.
- Forge: edit a legitimate made-up Northwind letter and watch which seal breaks. Educational only.

Keyboard: focus the letter, arrow keys move the lens, `[` and `]` step findings. Touch: drag on the letter.

## The case the engine cannot decide

"GitHub asks for a password" is fully authenticated mail from `github.com` with a link to `github.com/login`. The engine says LOOKS SAFE. A stolen mailbox can still send that letter. PhishLens only reads the text.

## Tool improvement

```sh
python -m phishlens report file.eml --html
```

writes one self-contained offline HTML file with the same lens view, for a colleague or a help desk.

Engine gaps closed while writing the hard cases, in both Python and JavaScript, with tests:

- CSS-hidden HTML and HTML comments that carry links
- zero-width and direction-override characters in headers, bodies, and URLs

## Limits

PhishLens still judges only the pasted text. It does not fetch links, look up DNS, or open a mailbox. A compromised real account can pass every seal. Short links are flagged, not expanded.

## Build and serve

```sh
python demo/make_cases.py
python demo/build.py
python -m http.server 32671 --directory demo
```

Open `http://127.0.0.1:32671/`. Relative URLs only. The lead hosts the folder at `https://battlettt.github.io/phishlens/demo/`.

## Image sources

The paper and wax textures are cropped from three photographs listed as public domain on Wikimedia Commons (checked 2026-12-24). The blotter and postmark are generated in code.

- `laid-letter.jpg`, `laid-envelope.jpg`: [Laid watermark, Robert C. Williams Paper Museum](https://commons.wikimedia.org/wiki/File:Laid_watermark_-_Robert_C._Williams_Paper_Museum_-_DSC00496.JPG), by Daderot.
- `wax-ok.png`, `wax-missing.png`: [Gewerbeverein Koenigreich Hannover seal, 1846](https://commons.wikimedia.org/wiki/File:Gewerbeverein_Koenigreich_Hannover_Direktion_1846_Wachssiegel.jpg), maker unknown.
- `wax-broken.png`: [Lakzegel op lompenpapier, GRID Grafisch Museum Groningen](https://commons.wikimedia.org/wiki/File:Lakzegel_op_lompenpapier_-_GRID_Grafisch_Museum_Groningen.jpg), by Anton Tiktak / Collectie Groningen.
