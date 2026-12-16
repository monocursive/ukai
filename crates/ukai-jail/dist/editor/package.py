"""Bundle the dependency-free extension locally. Does not publish or install."""
import json
from pathlib import Path
import sys
import zipfile

root = Path(__file__).resolve().parent
info = json.loads((root / "package.json").read_text())
manifest = f"""<?xml version="1.0" encoding="utf-8"?>
<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
  <Metadata>
    <Identity Language="en-US" Id="ukai" Version="{info['version']}" Publisher="monocursive"/>
    <DisplayName>Ukai</DisplayName>
    <Description xml:space="preserve">{info['description']}</Description>
    <Properties>
      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="{info['engines']['vscode']}"/>
      <Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="ui"/>
    </Properties>
  </Metadata>
  <Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation>
  <Dependencies/>
  <Assets><Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true"/></Assets>
</PackageManifest>"""
types = """<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="json" ContentType="application/json"/>
  <Default Extension="js" ContentType="application/javascript"/>
  <Default Extension="vsixmanifest" ContentType="text/xml"/>
</Types>"""
with zipfile.ZipFile(sys.argv[1], "x", zipfile.ZIP_DEFLATED) as bundle:
    bundle.writestr("[Content_Types].xml", types)
    bundle.writestr("extension.vsixmanifest", manifest)
    for name in ["package.json", "extension.js"]:
        bundle.write(root / name, "extension/" + name)
