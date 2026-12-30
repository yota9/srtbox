#!/bin/zsh
# The pane's tests: builds the same bundle as build.sh, as a script jsdom can run, and runs panel.test.mjs.
here=${0:A:h}; R=~/.hermes/hermes-agent; A=$R/apps/desktop; out=$(mktemp -d -t srtbox-ui)
es=$(ls $A/node_modules/.bin/esbuild $R/node_modules/.bin/esbuild 2>/dev/null | head -1)
NODE_PATH=$A/node_modules:$R/node_modules $es $here/main.js --bundle --format=iife --outfile=$out/out.js --alias:@=$A/src --alias:@hermes/plugin-sdk=$here/sdk.js \
  --loader:.svg=dataurl --loader:.png=dataurl --loader:.woff2=dataurl --loader:.ttf=dataurl --loader:.mp3=dataurl --jsx=automatic '--define:process.env.NODE_ENV="production"' '--define:import.meta.env={"DEV":false,"PROD":true,"MODE":"production"}' --log-level=error || exit 1
DESKTOP=$A BUNDLE=$out/out.js node --test --test-force-exit $here/panel.test.mjs; rc=$?
rm -rf $out
exit $rc
