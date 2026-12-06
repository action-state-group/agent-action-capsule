# SPDX-License-Identifier: BSD-3-Clause
# Build the Internet-Draft from the kramdown-rfc source.
#
# kramdown-rfc emits RFCXML v2, so the build converts v2 -> v3 with
# `xml2rfc --v2v3` before rendering text.
#
# Toolchain (one-time):
#   gem install kramdown-rfc
#   python3 -m venv ~/.venvs/x2r && ~/.venvs/x2r/bin/pip install xml2rfc==3.34.1

DRAFT    = draft-mih-scitt-agent-action-capsule-06
# NOTE: this draft is NOT covered by the spec staleness gate, which follows
# DRAFT above.  It cannot be, yet: a rebuild of -02 today renders
# I-D.mih-agent-reputation-predicates as "*** BROKEN REFERENCE ***" because
# that draft no longer resolves (datatracker doc page and bibxml3 endpoint both
# return 404), while the committed .txt still carries the fully rendered
# citation.  All three revisions -00/-01/-02 cite it.  Gating this draft before
# that is resolved would simply land a red gate.
BILATERAL = draft-mih-agent-bilateral-attestation-03
CPB      = draft-mih-sokolov-scitt-payload-binding-00
SELDISC  = draft-mih-scitt-agent-action-capsule-sel-disc-01
BUNDLE   = draft-mih-zhang-agent-disclosure-bundle-04
EVREQ    = draft-mih-agent-evidence-request-04
EVIDENCELAYER = draft-mih-agent-evidence-layer-01
SETTLEMENT = draft-mih-agent-settlement-records-01
XML2RFC  ?= $(shell command -v xml2rfc)
KDRFC    ?= $(shell command -v kramdown-rfc || ruby -e 'puts Gem.bindir + "/kramdown-rfc"')

.PHONY: all bilateral cpb seldisc bundle evreq evidencelayer settlement clean idnits idnits-evreq rebuild refresh-refs check

all: $(DRAFT).xml $(DRAFT).txt $(BUNDLE).xml $(BUNDLE).txt $(EVREQ).xml $(EVREQ).txt $(EVIDENCELAYER).xml $(EVIDENCELAYER).txt

# Force a rebuild from the Markdown source.
#
# `make` decides by modification time, and several routine git operations give a
# generated file a *fresh* mtime without changing its contents -- a fresh clone,
# a checkout, or resolving a conflict with `git checkout --ours`.  When that
# happens make judges the .xml newer than the .md, skips kramdown entirely, and
# regenerates only the .txt from the stale .xml.  The output says "Created file"
# and looks like a successful build while shipping the previous revision's text.
# Use this target after any merge or checkout; never restore a generated file
# from a branch and trust a plain `make`.
rebuild:
	rm -f $(DRAFT).xml $(DRAFT).txt
	$(MAKE) all

# Re-fetch the bibliographic reference cache.
#
# .refcache/ is COMMITTED so that building the draft never depends on
# bib.ietf.org being reachable.  Every uncached build fetches one file per
# external reference, so an outage at the IETF reds the spec gate on every open
# pull request simultaneously, for reasons unrelated to any of them.
#
# RFC references are immutable and need no refreshing.  References to
# Internet-Drafts are not -- and this draft cites several of them WITHOUT a
# version pin, so they resolve to whatever revision is current at fetch time.
# Run this before submitting a revision so a superseded I-D reference cannot be
# carried forward silently, and rebuild afterwards so the artifacts agree with
# the cache.
refresh-refs:
	rm -rf .refcache
	$(KDRFC) $(DRAFT).md > /dev/null
	@echo "refreshed: $$(ls .refcache | wc -l) references -- review 'git diff' before committing"

bilateral: $(BILATERAL).xml $(BILATERAL).txt

cpb: $(CPB).xml $(CPB).txt

seldisc: $(SELDISC).xml $(SELDISC).txt

bundle: $(BUNDLE).xml $(BUNDLE).txt

evreq: $(EVREQ).xml $(EVREQ).txt

evidencelayer: $(EVIDENCELAYER).xml $(EVIDENCELAYER).txt

settlement: $(SETTLEMENT).xml $(SETTLEMENT).txt

# md -> v2 xml -> v3 xml (committed artifact is v3)
$(DRAFT).xml: $(DRAFT).md
	$(KDRFC) $(DRAFT).md > .$(DRAFT).v2.xml
	$(XML2RFC) --v2v3 .$(DRAFT).v2.xml -o $(DRAFT).xml
	@rm -f .$(DRAFT).v2.xml

$(BILATERAL).xml: $(BILATERAL).md
	$(KDRFC) $(BILATERAL).md > .$(BILATERAL).v2.xml
	$(XML2RFC) --v2v3 .$(BILATERAL).v2.xml -o $(BILATERAL).xml
	@rm -f .$(BILATERAL).v2.xml

$(CPB).xml: $(CPB).md
	$(KDRFC) $(CPB).md > .$(CPB).v2.xml
	$(XML2RFC) --v2v3 .$(CPB).v2.xml -o $(CPB).xml
	@rm -f .$(CPB).v2.xml

$(SELDISC).xml: $(SELDISC).md
	$(KDRFC) $(SELDISC).md > .$(SELDISC).v2.xml
	$(XML2RFC) --v2v3 .$(SELDISC).v2.xml -o $(SELDISC).xml
	@rm -f .$(SELDISC).v2.xml

# The committed bundle .xml omits kramdown-rfc's embedded gzipped source copy,
# as the evidence-request .xml does.
$(BUNDLE).xml: $(BUNDLE).md
	$(KDRFC) $(BUNDLE).md > .$(BUNDLE).v2.xml
	$(XML2RFC) --v2v3 .$(BUNDLE).v2.xml -o .$(BUNDLE).v3.xml
	sed '/<!-- ##markdown-source:/,/-->/d' .$(BUNDLE).v3.xml > $(BUNDLE).xml
	@rm -f .$(BUNDLE).v2.xml .$(BUNDLE).v3.xml

# The committed evidence-request .xml omits kramdown-rfc's embedded gzipped
# source copy (build metadata, not draft content).
$(EVREQ).xml: $(EVREQ).md
	$(KDRFC) $(EVREQ).md > .$(EVREQ).v2.xml
	$(XML2RFC) --v2v3 .$(EVREQ).v2.xml -o .$(EVREQ).v3.xml
	sed '/<!-- ##markdown-source:/,/-->/d' .$(EVREQ).v3.xml > $(EVREQ).xml
	@rm -f .$(EVREQ).v2.xml .$(EVREQ).v3.xml

$(EVIDENCELAYER).xml: $(EVIDENCELAYER).md
	$(KDRFC) $(EVIDENCELAYER).md > .$(EVIDENCELAYER).v2.xml
	$(XML2RFC) --v2v3 .$(EVIDENCELAYER).v2.xml -o .$(EVIDENCELAYER).v3.xml
	sed '/<!-- ##markdown-source:/,/-->/d' .$(EVIDENCELAYER).v3.xml > $(EVIDENCELAYER).xml
	@rm -f .$(EVIDENCELAYER).v2.xml .$(EVIDENCELAYER).v3.xml

$(SETTLEMENT).xml: $(SETTLEMENT).md
	$(KDRFC) $(SETTLEMENT).md > .$(SETTLEMENT).v2.xml
	$(XML2RFC) --v2v3 .$(SETTLEMENT).v2.xml -o .$(SETTLEMENT).v3.xml
	sed '/<!-- ##markdown-source:/,/-->/d' .$(SETTLEMENT).v3.xml > $(SETTLEMENT).xml
	@rm -f .$(SETTLEMENT).v2.xml .$(SETTLEMENT).v3.xml

# v3 xml -> text
$(DRAFT).txt: $(DRAFT).xml
	$(XML2RFC) --text --v3 $(DRAFT).xml -o $(DRAFT).txt

$(BILATERAL).txt: $(BILATERAL).xml
	$(XML2RFC) --text --v3 $(BILATERAL).xml -o $(BILATERAL).txt

$(CPB).txt: $(CPB).xml
	$(XML2RFC) --text --v3 $(CPB).xml -o $(CPB).txt

$(SELDISC).txt: $(SELDISC).xml
	$(XML2RFC) --text --v3 $(SELDISC).xml -o $(SELDISC).txt

$(BUNDLE).txt: $(BUNDLE).xml
	$(XML2RFC) --text --v3 $(BUNDLE).xml -o $(BUNDLE).txt

$(EVREQ).txt: $(EVREQ).xml
	$(XML2RFC) --text --v3 $(EVREQ).xml -o $(EVREQ).txt

$(EVIDENCELAYER).txt: $(EVIDENCELAYER).xml
	$(XML2RFC) --text --v3 $(EVIDENCELAYER).xml -o $(EVIDENCELAYER).txt

$(SETTLEMENT).txt: $(SETTLEMENT).xml
	$(XML2RFC) --text --v3 $(SETTLEMENT).xml -o $(SETTLEMENT).txt

idnits: $(DRAFT).txt
	npx --yes @ietf-tools/idnits $(DRAFT).txt

idnits-evreq: $(EVREQ).txt
	npx --yes @ietf-tools/idnits $(EVREQ).txt

check:
	python3 check_verdict_class_refs.py

clean:
	rm -f .$(DRAFT).v2.xml .$(BILATERAL).v2.xml .$(CPB).v2.xml .$(SELDISC).v2.xml .$(BUNDLE).v2.xml .$(EVREQ).v2.xml .$(EVREQ).v3.xml .$(EVIDENCELAYER).v2.xml .$(EVIDENCELAYER).v3.xml .$(SETTLEMENT).v2.xml .$(SETTLEMENT).v3.xml
