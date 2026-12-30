require 'json'

package_json = JSON.parse(File.read(File.join(__dir__, '..', 'package.json')))

Pod::Spec.new do |s|
  s.name           = 'MulverseMsPqvMobile'
  s.version        = package_json['version']
  s.summary        = package_json['description']
  s.license        = { :type => 'MIT OR Apache-2.0' }
  s.homepage       = 'https://mulverse.com'
  s.authors        = 'Mulverse Security Engineering'
  s.platforms      = { :ios => '15.1' }
  s.swift_version  = '5.9'
  s.source         = { :git => 'https://github.com/mulverse/mulverse-safe.git', :tag => s.version.to_s }

  s.dependency 'ExpoModulesCore'

  s.source_files = '*.swift', '*.h'
  s.vendored_frameworks = 'MsPqvFfi.xcframework'
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'SWIFT_COMPILATION_MODE' => 'wholemodule'
  }
end
