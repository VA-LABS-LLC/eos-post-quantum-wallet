require "json"
package = JSON.parse(File.read(File.join(__dir__, "package.json")))

Pod::Spec.new do |s|
  s.name                 = "PqKeys"
  s.version              = package["version"]
  s.summary              = package["description"]
  s.homepage             = "https://example.invalid"
  s.license              = "MIT"
  s.author               = "prototype"
  s.source               = { :path => "." }
  s.platforms            = { :ios => min_ios_version_supported }
  s.swift_version        = "5.9"
  s.source_files         = "ios/*.{h,mm,swift}"
  s.private_header_files = "ios/*.h"
  s.vendored_frameworks  = "vendor/pq.xcframework" # made by build.sh
  s.frameworks           = "Security", "LocalAuthentication", "CryptoKit"
  s.pod_target_xcconfig  = { "DEFINES_MODULE" => "YES" }
  install_modules_dependencies(s)
end
