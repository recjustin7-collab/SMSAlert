#!/bin/zsh
set -eu
cd "${0:A:h}"
v=$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' Info.plist)
name="SMSAlert-$v"
mkdir -p dist
tmp=$(mktemp -d "$PWD/dist/tmp.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
app="$tmp/SMSAlert.app"
dest="$tmp/$name"
mkdir -p "$app/Contents/MacOS" "$dest"
cp Info.plist "$app/Contents/"
swiftc -swift-version 5 -target "$(uname -m)-apple-macosx13.0" -module-cache-path "$PWD/dist/modules" SMSAlert.swift -o "$app/Contents/MacOS/SMSAlert"
codesign --force --sign - "$app"
codesign --verify --strict "$app"
"$app/Contents/MacOS/SMSAlert" --check
ditto -c -k --keepParent "$app" "$dest/SMSAlert.payload"
hash=$(shasum -a 256 "$dest/SMSAlert.payload" | cut -d ' ' -f 1)
sed "s/HASH_HERE/$hash/" Install.command.in > "$dest/Install.command"
chmod +x "$dest/Install.command"
zsh -n "$dest/Install.command"
cp SMSAlert.swift LICENSE "$dest/"
(cd "$tmp" && zip -qr "$name.zip" "$name")
mv "$tmp/$name.zip" "dist/$name.zip"
unzip -tq "dist/$name.zip"
