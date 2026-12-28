#!/bin/bash
# Package locally by default. Publishing requires a pushed, clean main branch.
set -euo pipefail
cd "$(dirname "$0")"
case "$#" in
  0) publish=no ;;
  1) [[ "$1" == --publish ]] || exit 2; publish=yes ;;
  *) echo "Usage: $0 [--publish]" >&2; exit 2 ;;
esac

repo=jiangzhu123/SplitProxy
version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' Resources/Info.plist)"
build="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' Resources/Info.plist)"
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ && "$build" =~ ^[1-9][0-9]*$ ]] || exit 2
tag="v$version"
base="dist/SplitProxy-$tag-arm64"
if [[ "$publish" == yes ]]; then
  export GH_HOST=github.com
  head="$(git rev-parse HEAD)"
  [[ "$(git branch --show-current)" == main && -z "$(git status --porcelain)" ]] || {
    echo "请先将发布版本提交到 main，保持工作区干净。" >&2; exit 1; }
  [[ "$(gh api "repos/$repo" --jq .private)" == true &&
     "$(gh api "repos/$repo/commits/main" --jq .sha)" == "$head" ]] || {
    echo "目标仓库必须为私有，且远程 main 必须与本地提交一致。" >&2; exit 1; }
  old="$(gh api "repos/$repo/releases/latest" --jq .tag_name)"
  old_build="$(gh api "repos/$repo/contents/Resources/Info.plist?ref=$old" -H 'Accept: application/vnd.github.raw+json' |
    /usr/bin/python3 -c 'import plistlib,sys;print(plistlib.loads(sys.stdin.buffer.read())["CFBundleVersion"])')"
  /usr/bin/python3 - "$old" "$tag" "$old_build" "$build" <<'PY'
import re,sys
def version(tag):
    if not re.fullmatch(r'v\d+\.\d+\.\d+',tag):
        sys.exit('无法确认版本顺序')
    return tuple(map(int,tag[1:].split('.')))
if version(sys.argv[1]) >= version(sys.argv[2]) or int(sys.argv[3]) >= int(sys.argv[4]):
    sys.exit('版本号和构建号都必须高于现有正式版')
PY
fi

./package-dmg.sh
/usr/bin/swiftc -O -target arm64-apple-macosx13.0 Tools/SignUpdate.swift -o build/sign-update
/usr/bin/ditto -c -k --norsrc --keepParent build/SplitProxy.app "$base.zip"
./build/sign-update Resources/UpdatePublicKey "$base.zip"
/usr/bin/swiftc -target arm64-apple-macosx13.0 Sources/AppUpdateEngine.swift tests/app_updates.swift -o build/update-tests
./build/update-tests
./build/update-tests "$base.zip"
/usr/bin/shasum -a 256 "$base.zip" "$base.zip.sig"

if [[ "$publish" == yes ]]; then
  [[ "$(git rev-parse HEAD)" == "$head" && -z "$(git status --porcelain)" ]] || exit 1
  gh release create "$tag" "$base.dmg" "$base.zip" "$base.zip.sig" \
    --repo "github.com/$repo" --target "$head" --latest --title "SplitProxy $tag" \
    --notes "适用于 Apple 芯片 Mac，构建 ${build}。首次安装使用 DMG。启用自动更新后，SplitProxy 通过本机已登录的 GitHub CLI 获取私有正式版，验证签名后在正常退出时安装。"
fi
