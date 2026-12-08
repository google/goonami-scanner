/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Package fakencrack provides a fake implementation of the ncrack client for testing.
package fakencrack

import (
	"context"
	"os"
	"strings"

	"github.com/google/goonami-scanner/common/clients/ncrack"
)

// RunFunc is an optional callback invoked by Client.Run when set.
type RunFunc func(ctx context.Context, req *ncrack.Request) (*ncrack.OutputNormal, error)

// Client is a fake implementation of the ncrack.Client interface.
type Client struct {
	output           *ncrack.OutputNormal
	err              error
	runFunc          RunFunc
	excludedServices []string
}

// New creates a new fake ncrack client returning the given output and error.
func New(output *ncrack.OutputNormal, err error) *Client {
	return &Client{
		output: output,
		err:    err,
	}
}

// NewWithFunc creates a new fake ncrack client that delegates Run calls to fn.
func NewWithFunc(fn RunFunc) *Client {
	return &Client{
		runFunc: fn,
	}
}

// FromFile creates a fake ncrack client by loading and parsing a normal report file.
func FromFile(path string) (*Client, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	output, err := ncrack.ParseNormalOutput(data)
	if err != nil {
		return nil, err
	}

	return &Client{
		output: output,
	}, nil
}

// WithExcludedServices configures the fake client to treat the given services as excluded.
func (c *Client) WithExcludedServices(services ...string) *Client {
	c.excludedServices = append([]string(nil), services...)
	return c
}

// IsTargetServiceExcluded reports whether targetService is in the fake client's excluded list.
func (c *Client) IsTargetServiceExcluded(targetService string) bool {
	for _, s := range c.excludedServices {
		if strings.EqualFold(s, targetService) {
			return true
		}
	}
	return false
}

// Run returns the fake ncrack output and error, or invokes the configured RunFunc.
func (c *Client) Run(ctx context.Context, req *ncrack.Request) (*ncrack.OutputNormal, error) {
	if c.runFunc != nil {
		return c.runFunc(ctx, req)
	}
	return c.output, c.err
}
