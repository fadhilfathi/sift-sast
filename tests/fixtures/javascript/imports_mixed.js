// Fixture for javascript/imports.scm, covering ES and CommonJS forms.

import express from "express";
import { readFile, writeFile as wf } from "node:fs/promises";
import * as path from "path";
import "dotenv/config";
const { Router, json: parseJson } = require("express");
const local = require("./helpers");
require("reflect-metadata");
