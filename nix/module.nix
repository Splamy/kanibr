{ self }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib)
    concatMapStringsSep
    mapAttrsToList
    mkEnableOption
    mkIf
    mkOption
    optionalAttrs
    types
    ;

  cfg = config.services.kanibr;
  serviceKeys = builtins.attrNames cfg.services;

  serviceModule =
    { name, ... }:
    {
      options = {
        serviceName = mkOption {
          type = types.nonEmptyStr;
          description = "Unique human-readable name used to bind the session to this service.";
        };

        issuerUrl = mkOption {
          type = types.nonEmptyStr;
          example = "https://idm.example.com/oauth2/openid/myapp/";
          description = "Client-specific Kanidm OIDC issuer URL.";
        };

        clientId = mkOption {
          type = types.nonEmptyStr;
          description = "Kanidm OAuth2 integration name and client ID.";
        };

        clientSecretFile = mkOption {
          type = types.nonEmptyStr;
          example = "/run/secrets/kanibr-myapp-client";
          description = "Path to the Kanidm client secret. The file is loaded as a systemd credential.";
        };

        externalUrl = mkOption {
          type = types.nonEmptyStr;
          example = "https://app.example.com";
          description = "Public HTTPS origin of the protected virtual host.";
        };

        socketPath = mkOption {
          type = types.strMatching "^/.*";
          default = "/run/kanibr/${lib.toLower name}.sock";
          defaultText = lib.literalExpression ''"/run/kanibr/''${lib.toLower name}.sock"'';
          description = "Unix socket used by Caddy for this service.";
        };

        scopes = mkOption {
          type = types.listOf types.nonEmptyStr;
          default = [
            "openid"
            "profile"
            "email"
            "groups_name"
          ];
          description = "OIDC scopes requested from Kanidm. Must include openid.";
        };
      };
    };

  environmentFor = key: service: {
    "KANIBR_${key}_SERVICE_NAME" = service.serviceName;
    "KANIBR_${key}_ISSUER_URL" = service.issuerUrl;
    "KANIBR_${key}_CLIENT_ID" = service.clientId;
    "KANIBR_${key}_EXTERNAL_URL" = service.externalUrl;
    "KANIBR_${key}_SOCKET_PATH" = service.socketPath;
    "KANIBR_${key}_SCOPES" = lib.concatStringsSep " " service.scopes;
  };

  clientCredentialName = key: "client-secret-${lib.toLower key}";

  secretExports = concatMapStringsSep "\n" (
    key:
    let
      credential = clientCredentialName key;
    in
    ''
      export KANIBR_${key}_CLIENT_SECRET
      KANIBR_${key}_CLIENT_SECRET="$(< "$CREDENTIALS_DIRECTORY/${credential}")"
    ''
  ) serviceKeys;

  launcher = pkgs.writeShellScript "kanibr-start" ''
    set -eu

    export KANIBR_COOKIE_SECRET
    KANIBR_COOKIE_SECRET="$(< "$CREDENTIALS_DIRECTORY/cookie-secret")"

    ${secretExports}

    exec ${lib.getExe cfg.package}
  '';
in
{
  options.services.kanibr = {
    enable = mkEnableOption "the Kanibr authentication gateway";

    package = mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.kanibr;
      defaultText = lib.literalExpression "inputs.kanibr.packages.\${pkgs.system}.kanibr";
      description = "Kanibr package to run.";
    };

    cookieSecretFile = mkOption {
      type = types.nonEmptyStr;
      example = "/run/secrets/kanibr-cookie";
      description = "Path to a file containing the base64-encoded cookie secret. Loaded as a systemd credential.";
    };

    logLevel = mkOption {
      type = types.nonEmptyStr;
      default = "info";
      description = "Tracing filter passed as KANIBR_LOG.";
    };

    user = mkOption {
      type = types.nonEmptyStr;
      default = "kanibr";
      description = "User account under which Kanibr runs.";
    };

    group = mkOption {
      type = types.nonEmptyStr;
      default = "kanibr";
      description = "Group owning the Unix sockets. Add the Caddy user to this group.";
    };

    services = mkOption {
      type = types.attrsOf (types.submodule serviceModule);
      default = { };
      example = lib.literalExpression ''
        {
          APP = {
            serviceName = "my-app";
            issuerUrl = "https://idm.example.com/oauth2/openid/myapp/";
            clientId = "myapp";
            clientSecretFile = "/run/secrets/kanibr-myapp-client";
            externalUrl = "https://app.example.com";
          };
        }
      '';
      description = "Kanidm integrations keyed by their uppercase KANIBR environment grouping key.";
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.services != { };
        message = "services.kanibr.services must define at least one service";
      }
      {
        assertion = builtins.all (key: builtins.match "[A-Z0-9_]+" key != null) serviceKeys;
        message = "services.kanibr.services keys may contain only A-Z, 0-9, and underscore";
      }
      {
        assertion = builtins.all (service: builtins.elem "openid" service.scopes) (
          builtins.attrValues cfg.services
        );
        message = "every Kanibr service must request the openid scope";
      }
    ];

    users.users = optionalAttrs (cfg.user == "kanibr") {
      kanibr = {
        isSystemUser = true;
        inherit (cfg) group;
      };
    };
    users.groups = optionalAttrs (cfg.group == "kanibr") { kanibr = { }; };

    systemd.services.kanibr = {
      description = "Kanibr authentication gateway";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];

      environment = {
        KANIBR_LOG = cfg.logLevel;
      }
      // lib.foldl' lib.recursiveUpdate { } (mapAttrsToList environmentFor cfg.services);

      serviceConfig = {
        Type = "simple";
        ExecStart = launcher;
        User = cfg.user;
        Group = cfg.group;
        RuntimeDirectory = "kanibr";
        RuntimeDirectoryMode = "0750";
        Restart = "on-failure";

        LoadCredential = [
          "cookie-secret:${cfg.cookieSecretFile}"
        ]
        ++ mapAttrsToList (
          key: service: "${clientCredentialName key}:${service.clientSecretFile}"
        ) cfg.services;

        CapabilityBoundingSet = "";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectSystem = "strict";
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        UMask = "0007";
      };
    };
  };
}
