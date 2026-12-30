#!/bin/zsh
# Panel preview: our plugin.js with the real components and styles of the installed Hermes Desktop and a fake backend (sdk.js).
# usage: build.sh <output dir>, then serve that directory over http and open index.html
here=${0:A:h}; out=${1:?output directory}; R=~/.hermes/hermes-agent; A=$R/apps/desktop
mkdir -p $out/assets && cp $A/dist/assets/*.(css|ttf|woff2)(N) $out/assets/
es=$(ls $A/node_modules/.bin/esbuild $R/node_modules/.bin/esbuild 2>/dev/null | head -1)
NODE_PATH=$A/node_modules:$R/node_modules $es $here/main.js --bundle --format=esm --outfile=$out/out.js --alias:@=$A/src --alias:@hermes/plugin-sdk=$here/sdk.js \
  --loader:.svg=dataurl --loader:.png=dataurl --loader:.woff2=dataurl --loader:.ttf=dataurl --loader:.mp3=dataurl --jsx=automatic '--define:process.env.NODE_ENV="production"' '--define:import.meta.env={"DEV":false,"PROD":true,"MODE":"production"}' || exit 1
{ echo '<!doctype html><html lang="ru"><head><meta charset="utf-8">'; for f in $out/assets/*.css; do echo "<link rel=\"stylesheet\" href=\"assets/${f:t}\">"; done
  echo '</head><body><div id="root"></div><script type="module" src="out.js"></script></body></html>'; } > $out/index.html
