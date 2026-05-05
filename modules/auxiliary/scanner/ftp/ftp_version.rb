##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::Ftp
  include Msf::Auxiliary::Scanner
  include Msf::Auxiliary::Report

  def initialize
    super(
      'Name' => 'FTP Version Scanner',
      'Description' => %q{
        This module tries to identify the version of an FTP service by reading its banner.
      },
      'Author' => [
        'hdm',
        'g0tmi1k' # @g0tmi1k - additional features
      ],
      'License' => MSF_LICENSE,
      'Notes' => {
        'Stability' => [CRASH_SAFE],
        'Reliability' => [],
        'SideEffects' => [IOC_IN_LOGS]
      }
    )

    register_options(
      [
        Opt::RPORT(21),
      ]
    )

    # XXXX: One day, might be nice to enum via doing: `send_cmd(['xxx'])` {STAT,SYST,FEAT}
    deregister_options('FTPUSER', 'FTPPASS')
  end

  def sanitize_ftp_response(str)
    Rex::Text.to_hex_ascii(str.to_s.gsub(/^\d{3}[\s-]/, '').strip.gsub(/\A\(|\)\z/, ''))
  end

  def run_host(_target_host)
    connect(true, false)

    if banner
      banner_sanitized = sanitize_ftp_response(banner)
      print_good("FTP Banner: #{banner_sanitized}")
      report_service(
        host: rhost,
        port: rport,
        name: 'ftp',
        info: banner_sanitized
      )
      report_note(
        host: rhost,
        port: rport,
        proto: 'tcp',
        type: 'ftp.banner',
        data: { banner: banner.strip }
      )
    end
  rescue ::Rex::ConnectionRefused
    vprint_error('Connection refused')
    report_host(host: rhost)
  rescue ::Rex::TimeoutError, ::Rex::ConnectionError, ::EOFError, ::Errno::ECONNREFUSED => e
    vprint_error(e.message)
    report_host(host: rhost)
  rescue ::Interrupt
    raise $ERROR_INFO
  ensure
    disconnect
  end
end
