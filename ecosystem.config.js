"use strict";

module.exports = {
  apps: [
    {
      name: "bot-sniper-6",
      script: "robot.js",
      instances: 1,
      exec_mode: "fork",
      autorestart: true,
      watch: false,
      max_memory_restart: "512M",
      env: {
        NODE_ENV: "production"
      }
    }
  ]
};
