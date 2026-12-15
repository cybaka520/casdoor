// Copyright 2026 Casdoor Inc. All Rights Reserved.
//
// This file is part of the commercial and enterprise editions of Casdoor and is licensed under the Casdoor Enterprise
// License, not the Apache License 2.0. You may not use this file except in compliance with that license, see
// ee/LICENSE.

package ee

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/beego/beego/v2/core/logs"
	"github.com/casdoor/casdoor/conf"
	"github.com/casdoor/casdoor/ip"
	"github.com/casdoor/casdoor/object"
	"github.com/casdoor/casdoor/util"
)

// SigninTrace is a location or a device that a user has signed in from
type SigninTrace struct {
	Owner    string `xorm:"varchar(100) notnull pk" json:"owner"`
	UserName string `xorm:"varchar(100) notnull pk" json:"user"`
	Kind     string `xorm:"varchar(20) notnull pk" json:"kind"`
	TraceKey string `xorm:"varchar(200) notnull pk" json:"traceKey"`

	CreatedTime  string `xorm:"varchar(100)" json:"createdTime"`
	LastSeenTime string `xorm:"varchar(100)" json:"lastSeenTime"`
	Ip           string `xorm:"varchar(100)" json:"ip"`
	UserAgent    string `xorm:"varchar(500)" json:"userAgent"`
	Count        int    `json:"count"`
}

var (
	ipDbOnce   sync.Once
	ipDbLoaded bool
)

// getIpLocation names the place of an IP: the city from the IP database configured by "ipDbFile" (the ipip.net
// 17mon format), otherwise the IPv4 /16 or IPv6 /48 network, which changes with the place in most cases
func getIpLocation(clientIp string) string {
	ipDbOnce.Do(func() {
		if file := conf.GetConfigString("ipDbFile"); file != "" {
			if err := ip.Init(file); err != nil {
				logs.Warn("the IP database: %s is not loaded: %s", file, err.Error())
			} else {
				ipDbLoaded = true
			}
		}
	})

	parsed := net.ParseIP(clientIp)
	if parsed == nil {
		return ""
	}
	if parsed.IsLoopback() || parsed.IsPrivate() {
		return "intranet"
	}

	if ipDbLoaded && parsed.To4() != nil {
		if info, err := ip.Find(clientIp); err == nil && info.Country != "" {
			// ipdb / 17mon 对缺失字段返回 N/A，直接拼接会让邮件出现 "N/A N/A 杭州"
			parts := make([]string, 0, 3)
			for _, field := range []string{info.Country, info.Region, info.City} {
				if field != "" && field != ip.Null {
					parts = append(parts, field)
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, " ")
			}
		}
	}

	if v4 := parsed.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.0.0/16", v4[0], v4[1])
	}
	return (&net.IPNet{IP: parsed.Mask(net.CIDRMask(48, 128)), Mask: net.CIDRMask(48, 128)}).String()
}

func getSigninTraces(owner string, user string) ([]*SigninTrace, error) {
	traces := []*SigninTrace{}
	err := object.GetOrmer().Engine.Find(&traces, &SigninTrace{Owner: owner, UserName: user})
	return traces, err
}

func upsertSigninTrace(user *object.User, kind string, key string, clientIp string, userAgent string, existing *SigninTrace) error {
	now := util.GetCurrentTime()
	if existing != nil {
		existing.LastSeenTime = now
		existing.Ip = clientIp
		existing.UserAgent = object.TruncateString(userAgent, 500)
		existing.Count++
		_, err := object.GetOrmer().Engine.Cols("last_seen_time", "ip", "user_agent", "count").
			Update(existing, &SigninTrace{Owner: user.Owner, UserName: user.Name, Kind: kind, TraceKey: key})
		return err
	}

	_, err := object.GetOrmer().Engine.Insert(&SigninTrace{
		Owner:        user.Owner,
		UserName:     user.Name,
		Kind:         kind,
		TraceKey:     key,
		CreatedTime:  now,
		LastSeenTime: now,
		Ip:           clientIp,
		UserAgent:    object.TruncateString(userAgent, 500),
		Count:        1,
	})
	return err
}

// DecodeDeviceLabel 还原 AMLL Hub 后端拼装好的设备名（如 "Samsung Galaxy S24 Ultra · Android 14 · Chrome"）。
// 后端用 URL 编码承载中文；头缺失或解码失败时返回空字符串，调用方回退到原始 UA。
func DecodeDeviceLabel(raw string) string {
	if raw == "" {
		return ""
	}
	if label, err := url.QueryUnescape(raw); err == nil {
		return label
	}
	return ""
}

// CheckSigninRisk records where and on which device the user signs in, and emails the user when it is a new place
// or a new device under the organization's security policy. The first sign-in only records.
func CheckSigninRisk(user *object.User, clientIp string, deviceId string, userAgent string, deviceLabel string) {
	policy := GetCachedSecurityPolicy(user.Owner)
	if policy == nil || (!policy.AlertOnNewLocation && !policy.AlertOnNewDevice) {
		return
	}

	go func() {
		traces, err := getSigninTraces(user.Owner, user.Name)
		if err != nil {
			logs.Warn("the sign-in traces of the user: %s are not read: %s", user.GetId(), err.Error())
			return
		}

		hasKind := map[string]bool{}
		existing := map[string]*SigninTrace{}
		for _, trace := range traces {
			hasKind[trace.Kind] = true
			existing[trace.Kind+"/"+trace.TraceKey] = trace
		}

		rows := []signinAlertRow{}
		check := func(enabled bool, kind string, key string, row signinAlertRow) bool {
			if !enabled || key == "" {
				return false
			}
			trace := existing[kind+"/"+key]
			isNew := trace == nil && hasKind[kind]
			if isNew {
				rows = append(rows, row)
			}
			if err := upsertSigninTrace(user, kind, key, clientIp, userAgent, trace); err != nil {
				logs.Warn("the sign-in trace of the user: %s is not saved: %s", user.GetId(), err.Error())
			}
			return isNew
		}

		location := getIpLocation(clientIp)
		dim := signinAlertDim{}
		dim.NewLocation = check(policy.AlertOnNewLocation, "location", location, signinAlertRow{Label: "地点", Value: location})
		// 设备行优先用后端解析好的型号；没有（老版本客户端）才退回原始 UA
		deviceValue := object.TruncateString(userAgent, 200)
		if deviceLabel != "" {
			deviceValue = object.TruncateString(deviceLabel, 200)
		}
		dim.NewDevice = check(policy.AlertOnNewDevice, "device", object.TruncateString(deviceId, 200), signinAlertRow{Label: "设备", Value: deviceValue})

		if len(rows) == 0 || user.Email == "" {
			return
		}

		organization, err := object.LookupOrganization("admin", user.Owner)
		if err != nil || organization == nil {
			return
		}

		now := time.Now()
		// 把定位信息放在最前面，设备/地点差异放在后面
		rows = append([]signinAlertRow{
			{Label: "账号", Value: user.Name},
			{Label: "IP", Value: clientIp},
			{Label: "时间", Value: now.Format("2006-01-02 15:04:05")},
		}, rows...)

		title := dim.subject()
		content := buildSigninRiskEmail(user.DisplayName, user.Name, now, rows, dim)
		err = sendOrganizationEmail(organization, title, content, []string{user.Email})
		if err != nil {
			logs.Warn("the sign-in alert to the user: %s is not sent: %s", user.GetId(), err.Error())
		}
	}()
}
