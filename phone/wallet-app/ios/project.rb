# Makes PQWallet.xcodeproj; needs the xcodeproj gem that comes with CocoaPods.
require 'xcodeproj'
p = Xcodeproj::Project.new('PQWallet.xcodeproj')
t = p.new_target(:application, 'PQWallet', :ios, '15.1')
t.add_file_references([p.main_group.new_file('main.mm')])
t.add_resources([p.main_group.new_file('main.jsbundle')])
t.build_configurations.each do |c|
  c.build_settings.merge!('INFOPLIST_FILE' => 'Info.plist', 'PRODUCT_BUNDLE_IDENTIFIER' => 'local.pqwallet.test', 'PRODUCT_NAME' => 'PQWallet',
    'CODE_SIGN_STYLE' => 'Manual', 'TARGETED_DEVICE_FAMILY' => '1', 'ENABLE_USER_SCRIPT_SANDBOXING' => 'NO', 'SWIFT_VERSION' => '5.0', 'GENERATE_INFOPLIST_FILE' => 'NO',
    'ASSETCATALOG_COMPILER_APPICON_NAME' => '', 'CLANG_ENABLE_OBJC_ARC' => 'YES', 'LD_RUNPATH_SEARCH_PATHS' => '$(inherited) @executable_path/Frameworks')
end
p.save
