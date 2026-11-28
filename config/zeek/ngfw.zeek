@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl

# The appliance's passive sensor produces JSON for Alloy to ship to Loki.
redef LogAscii::use_json = T;
redef Log::default_rotation_interval = 1hr;
